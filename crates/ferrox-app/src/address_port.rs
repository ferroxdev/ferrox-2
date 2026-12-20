use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::sockopt::AddressPortStrategy;

const SRV: u16 = 33;
const TXT: u16 = 16;
const TIMEOUT: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(100);
const ANSWER_MAX: usize = 4096;

fn cancelled() -> bool {
    crate::proxy::dial_cancelled()
}

/// The destination a strategy takes a named edge to, or `None` when the lookup
/// answers nothing usable and the original name is dialled as configured.
pub(crate) fn replace(
    strategy: AddressPortStrategy,
    host: &str,
    port: u16,
) -> Option<(String, u16)> {
    let (by_srv, port_of, address_of) = strategy.overrides()?;
    if cancelled() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let servers = nameservers();
    let (answer_host, answer_port) = if by_srv {
        srv(&servers, host)?
    } else {
        txt(&servers, host)?
    };
    Some((
        if address_of {
            answer_host
        } else {
            host.to_owned()
        },
        if port_of { answer_port } else { port },
    ))
}

/// The first usable SRV record of xray's `_service._proto.name` form: the
/// lowest priority, then one record weighted by its share of that group.
fn srv(servers: &[SocketAddr], host: &str) -> Option<(String, u16)> {
    let mut parts = host.splitn(3, '.');
    let service = parts.next()?.get(1..)?;
    let proto = parts.next()?.get(1..)?;
    let name = parts.next()?;
    let mut rows = srv_rows(servers, service, proto, name);
    if rows.is_empty() {
        return None;
    }
    rows.sort_by_key(|row| row.0);
    let priority = rows[0].0;
    let group: Vec<&(u16, u16, u16, String)> =
        rows.iter().filter(|row| row.0 == priority).collect();
    let at = weighted(&group)?;
    let row = group[at];
    Some((row.3.clone(), row.2))
}

/// Every SRV answer for one `_service._proto.name`, as the overlay discovery reads them.
pub(crate) fn srv_rows(
    servers: &[SocketAddr],
    service: &str,
    proto: &str,
    name: &str,
) -> Vec<(u16, u16, u16, String)> {
    let query = srv_query(service, proto, name);
    let Some(records) = query_records(servers, &query, SRV) else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for record in &records {
        if record.len() < 7 {
            continue;
        }
        let priority = u16::from_be_bytes([record[0], record[1]]);
        let weight = u16::from_be_bytes([record[2], record[3]]);
        let port = u16::from_be_bytes([record[4], record[5]]);
        let Some(target) = wire_name(&record[6..]) else {
            continue;
        };
        if target.is_empty() || target == "." {
            continue;
        }
        rows.push((
            priority,
            weight,
            port,
            target.trim_end_matches('.').to_owned(),
        ));
    }
    rows
}

/// The system nameservers the plaintext SRV path asks.
pub(crate) fn system_servers() -> Vec<SocketAddr> {
    nameservers()
}

fn srv_query(service: &str, proto: &str, name: &str) -> String {
    let mut out = String::with_capacity(service.len() + proto.len() + name.len() + 5);
    out.push('_');
    out.push_str(service);
    out.push_str("._");
    out.push_str(proto);
    out.push('.');
    out.push_str(name);
    out.push('.');
    out
}

/// The first TXT record that carries a `host:port` pair whose port parses.
fn txt(servers: &[SocketAddr], host: &str) -> Option<(String, u16)> {
    let query = if host.ends_with('.') {
        host.to_owned()
    } else {
        format!("{host}.")
    };
    let records = query_records(servers, &query, TXT)?;
    for record in &records {
        let Some(text) = txt_text(record) else {
            continue;
        };
        let Some((named, port)) = split_host_port(&text) else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        if named.is_empty() || !valid_name(named) {
            continue;
        }
        return Some((named.to_owned(), port));
    }
    None
}

/// Every TXT record for one name, joined the way Go joins character-strings.
pub(crate) fn txt_records(name: &str) -> Option<Vec<String>> {
    let query = if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    };
    let servers = nameservers();
    let records = query_records(&servers, &query, TXT)?;
    Some(
        records
            .iter()
            .filter_map(|record| txt_text(record))
            .collect(),
    )
}

/// RFC 2782's weighted pick inside one priority: with every weight zero the
/// first record is the answer, as Go's shuffle leaves it.
fn weighted(group: &[&(u16, u16, u16, String)]) -> Option<usize> {
    let total: u64 = group.iter().map(|row| u64::from(row.1)).sum();
    if total == 0 {
        return Some(0);
    }
    let mut raw = [0u8; 8];
    crate::entropy::fill(&mut raw)?;
    let mut at = u64::from_le_bytes(raw) % total;
    for (index, row) in group.iter().enumerate() {
        let weight = u64::from(row.1);
        if at < weight {
            return Some(index);
        }
        at -= weight;
    }
    Some(group.len() - 1)
}

#[cfg(test)]
mod math_order18_entropy {
    use super::*;

    #[test]
    fn the_weighted_picks_ride_one_entropy_fill() {
        crate::entropy::drain_to_boundary();
        let start = crate::entropy::fills();
        let row = (0u16, 1u16, 1u16, String::from("example"));
        let group = [&row];
        for _ in 0..256 {
            assert_eq!(weighted(&group), Some(0), "the one record is the answer");
        }
        assert_eq!(
            crate::entropy::fills() - start,
            1,
            "256 eight-byte draws ride one fill"
        );
    }
}

/// One uncompressed wire name from record data; a compression pointer or a
/// label that runs past the record refuses it.
fn wire_name(data: &[u8]) -> Option<String> {
    let mut at = 0;
    let mut out = String::new();
    loop {
        let span = usize::from(*data.get(at)?);
        at += 1;
        if span == 0 {
            break;
        }
        if span & 0xC0 != 0 {
            return None;
        }
        let label = data.get(at..at.checked_add(span)?)?;
        if label.contains(&b'.') {
            return None;
        }
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(std::str::from_utf8(label).ok()?);
        at += span;
    }
    Some(out)
}

/// A TXT record's character-strings joined the way Go joins them.
fn txt_text(record: &[u8]) -> Option<String> {
    if record.is_empty() {
        return None;
    }
    let mut at = 0;
    let mut out = String::new();
    while at < record.len() {
        let span = usize::from(record[at]);
        at += 1;
        let text = record.get(at..at.checked_add(span)?)?;
        out.push_str(std::str::from_utf8(text).ok()?);
        at += span;
    }
    Some(out)
}

/// Go's `SplitHostPort`: brackets name an IPv6 host, and a bare host may not
/// carry a colon of its own.
fn split_host_port(text: &str) -> Option<(&str, &str)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (named, rest) = rest.split_once(']')?;
        return Some((named, rest.strip_prefix(':')?));
    }
    let (named, port) = text.rsplit_once(':')?;
    if named.contains(':') {
        return None;
    }
    Some((named, port))
}

/// `net.ParseAddress`'s domain half: an address literal or a name a dial can
/// take. Anything else is not a usable record.
fn valid_name(named: &str) -> bool {
    named.parse::<IpAddr>().is_ok()
        || named.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_'
        })
}

fn query_records(servers: &[SocketAddr], name: &str, qtype: u16) -> Option<Vec<Vec<u8>>> {
    // Under a live TUN capture an installed resolver is authoritative even when it has only local servers: the plaintext system path would leave the capture on the physical underlay (or loop through the hijack stub out of it).
    if let Some(resolver) = crate::dnsapp::installed()
        && (resolver.has_network_servers() || crate::tun_route::live_capture())
    {
        return resolver.query_records(name, qtype);
    }
    let mut id = [0u8; 2];
    crate::entropy::fill(&mut id)?;
    let id = u16::from_be_bytes(id);
    let query = ferrox_core::dns::build_query(id, name.as_bytes(), qtype, None)?;
    for server in servers {
        if cancelled() {
            return None;
        }
        let Some((answer, packet)) = ask_udp(*server, &query, id).or_else(|| {
            if cancelled() {
                None
            } else {
                ask_tcp(*server, &query, id)
            }
        }) else {
            continue;
        };
        if cancelled() || answer.id != id || answer.rcode != 0 {
            continue;
        }
        if packet.get(2).is_none_or(|flags| flags & 0x80 == 0) {
            continue;
        }
        let reachable = ferrox_core::dns::reachable_owners(&packet, name.as_bytes());
        let records = answer
            .records
            .into_iter()
            .filter(|record| {
                record.kind == qtype
                    && reachable
                        .as_ref()
                        .is_some_and(|owners| owners.contains(&record.owner))
            })
            .map(|record| record.rdata)
            .collect();
        return Some(records);
    }
    None
}

fn ask_udp(
    server: SocketAddr,
    query: &[u8],
    id: u16,
) -> Option<(ferrox_core::dns::Answer, Vec<u8>)> {
    let bind = if server.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = Socket::new(
        Domain::for_address(server),
        Type::DGRAM,
        Some(Protocol::UDP),
    )
    .ok()?;
    {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let _routes = crate::tun_route::route_read();
        crate::sockopt::apply_underlay(None, &socket, server, false).ok()?;
        socket.bind(&SockAddr::from(bind)).ok()?;
        socket.connect(&SockAddr::from(server)).ok()?;
        socket.set_read_timeout(Some(POLL)).ok()?;
        socket.set_write_timeout(Some(TIMEOUT)).ok()?;
        if cancelled() {
            return None;
        }
        socket.send(query).ok()?;
    }
    let socket: UdpSocket = socket.into();
    let mut answer = vec![0u8; ANSWER_MAX];
    let deadline = Instant::now() + TIMEOUT;
    let read = loop {
        if cancelled() {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        socket.set_read_timeout(Some(remaining.min(POLL))).ok()?;
        match socket.recv(&mut answer) {
            Ok(read) => {
                if Instant::now() >= deadline {
                    return None;
                }
                break read;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return None,
        }
    };
    let packet = answer[..read].to_vec();
    let parsed = ferrox_core::dns::parse_answer(&packet)?;
    if parsed.id != id {
        return None;
    }
    if parsed.truncated {
        return None;
    }
    Some((parsed, packet))
}

fn ask_tcp(
    server: SocketAddr,
    query: &[u8],
    id: u16,
) -> Option<(ferrox_core::dns::Answer, Vec<u8>)> {
    if cancelled() {
        return None;
    }
    let socket = Socket::new(
        Domain::for_address(server),
        Type::STREAM,
        Some(Protocol::TCP),
    )
    .ok()?;
    {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        let _routes = crate::tun_route::route_read();
        crate::sockopt::apply_underlay(None, &socket, server, true).ok()?;
        crate::conn::connect_bounded(&socket, &SockAddr::from(server), TIMEOUT).ok()?;
    }
    if cancelled() {
        return None;
    }
    let mut stream: TcpStream = socket.into();
    stream.set_read_timeout(Some(POLL)).ok()?;
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    let length = u16::try_from(query.len()).ok()?;
    stream.write_all(&length.to_be_bytes()).ok()?;
    stream.write_all(query).ok()?;
    let deadline = Instant::now() + TIMEOUT;
    let mut head = [0u8; 2];
    read_cancellable(&mut stream, &mut head, deadline)?;
    let mut answer = vec![0u8; usize::from(u16::from_be_bytes(head))];
    read_cancellable(&mut stream, &mut answer, deadline)?;
    let parsed = ferrox_core::dns::parse_answer(&answer)?;
    (parsed.id == id).then_some((parsed, answer))
}

fn read_cancellable(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> Option<()> {
    let mut at = 0;
    while at < buffer.len() {
        if cancelled() {
            return None;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        stream.set_read_timeout(Some(remaining.min(POLL))).ok()?;
        match stream.read(&mut buffer[at..]) {
            Ok(0) => return None,
            Ok(read) => at += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return None,
        }
    }
    if cancelled() || Instant::now() >= deadline {
        return None;
    }
    Some(())
}

#[cfg(test)]
thread_local! {
    static TEST_SERVERS: std::cell::RefCell<Option<Vec<SocketAddr>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct TestServers(Option<Vec<SocketAddr>>);

#[cfg(test)]
impl Drop for TestServers {
    fn drop(&mut self) {
        let previous = self.0.take();
        TEST_SERVERS.with(|cell| *cell.borrow_mut() = previous);
    }
}

/// Point the strategy's lookups at a loopback nameserver for one test.
#[cfg(test)]
pub(crate) fn test_servers(servers: Vec<SocketAddr>) -> TestServers {
    let previous = TEST_SERVERS.with(|cell| cell.borrow_mut().replace(servers));
    TestServers(previous)
}

fn nameservers() -> Vec<SocketAddr> {
    #[cfg(test)]
    if let Some(servers) = TEST_SERVERS.with(|cell| cell.borrow().clone()) {
        return servers;
    }
    #[cfg(unix)]
    {
        unix_nameservers()
    }
    #[cfg(windows)]
    {
        windows_nameservers()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

#[cfg(unix)]
fn unix_nameservers() -> Vec<SocketAddr> {
    let Ok(conf) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    conf.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let named = words.next()?.split('#').next()?;
            named
                .parse::<IpAddr>()
                .ok()
                .map(|ip| SocketAddr::new(ip, 53))
        })
        .collect()
}

#[cfg(windows)]
fn windows_nameservers() -> Vec<SocketAddr> {
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{FIXED_INFO_W2KSP1, GetNetworkParams};

    let mut size = 0u32;
    let mut info = std::mem::MaybeUninit::<FIXED_INFO_W2KSP1>::zeroed();
    let status = unsafe { GetNetworkParams(info.as_mut_ptr(), &mut size) };
    if status != ERROR_BUFFER_OVERFLOW {
        return Vec::new();
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let status = unsafe { GetNetworkParams(buffer.as_mut_ptr().cast(), &mut size) };
    if status != ERROR_SUCCESS {
        return Vec::new();
    }
    let info = unsafe { &*buffer.as_ptr().cast::<FIXED_INFO_W2KSP1>() };
    let mut servers = Vec::new();
    let mut node: *const _ = &raw const info.DnsServerList;
    while !node.is_null() {
        let entry = unsafe { &*node };
        let raw = &entry.IpAddress.String;
        let end = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        let named: String = raw[..end].iter().map(|byte| *byte as u8 as char).collect();
        if let Ok(ip) = named.parse::<IpAddr>() {
            servers.push(SocketAddr::new(ip, 53));
        }
        node = entry.Next;
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wire(labels: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        for label in labels {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn srv_rdata(priority: u16, weight: u16, port: u16, target: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&priority.to_be_bytes());
        out.extend_from_slice(&weight.to_be_bytes());
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&wire(target));
        out
    }

    fn txt_rdata(text: &str) -> Vec<u8> {
        let mut out = vec![text.len() as u8];
        out.extend_from_slice(text.as_bytes());
        out
    }

    fn response(query: &[u8], qtype: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for record in records {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&qtype.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&(record.len() as u16).to_be_bytes());
            out.extend_from_slice(record);
        }
        out
    }

    /// One loopback nameserver answering a single query with `records`.
    fn nameserver(qtype: u16, records: Vec<Vec<u8>>) -> std::net::SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let address = socket.local_addr().expect("has an address");
        let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
        std::thread::spawn(move || {
            loop {
                let mut query = vec![0u8; ANSWER_MAX];
                let Ok((read, from)) = socket.recv_from(&mut query) else {
                    return;
                };
                let answer = response(&query[..read], qtype, &records);
                let _ = socket.send_to(&answer, from);
            }
        });
        address
    }

    #[test]
    fn an_srv_answer_replaces_the_half_the_strategy_names() {
        let target = ["edge", "example", "test"];
        let server = nameserver(SRV, vec![srv_rdata(0, 0, 9000, &target)]);
        let _servers = test_servers(vec![server]);
        let host = "_svc._tcp.example.test";

        assert_eq!(
            replace(AddressPortStrategy::SrvPortOnly, host, 1),
            Some((host.to_owned(), 9000))
        );
        assert_eq!(
            replace(AddressPortStrategy::SrvAddressOnly, host, 1),
            Some(("edge.example.test".to_owned(), 1))
        );
    }

    /// With a resolver installed, SRV answers come through its (possibly encrypted) transports — the plaintext system-nameserver path with its spoofable answer is not consulted.
    #[test]
    fn an_srv_strategy_prefers_the_installed_resolver_over_system_servers() {
        if !crate::conn::in_a_quiet_process(
            "address_port::tests::an_srv_strategy_prefers_the_installed_resolver_over_system_servers",
        ) {
            return;
        }
        let resolver_target = ["resolver-edge", "example", "test"];
        let resolver_server = nameserver(SRV, vec![srv_rdata(0, 0, 9001, &resolver_target)]);
        let system_target = ["spoofed", "example", "test"];
        let system_server = nameserver(SRV, vec![srv_rdata(0, 0, 9000, &system_target)]);
        let _servers = test_servers(vec![system_server]);
        crate::dnsapp::install(
            &crate::json::parse(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{}"]}}}}"#,
                resolver_server.port()
            ))
            .expect("config"),
        )
        .expect("resolvers installs");
        let got = replace(
            AddressPortStrategy::SrvPortAndAddress,
            "_svc._tcp.example.test",
            1,
        );
        crate::dnsapp::install(&crate::json::parse("{}").expect("parses"))
            .expect("resolver clears");
        assert_eq!(got, Some(("resolver-edge.example.test".to_owned(), 9001)));
    }

    /// An installed resolver with network servers that answers nothing usable is authoritative: the plaintext system path must not be consulted as a detour around it, however spoofable its answer.
    #[test]
    fn a_failing_installed_resolver_is_not_bypassed_to_system_servers() {
        if !crate::conn::in_a_quiet_process(
            "address_port::tests::a_failing_installed_resolver_is_not_bypassed_to_system_servers",
        ) {
            return;
        }
        let resolver_server = nameserver(SRV, vec![]);
        let system_target = ["spoofed", "example", "test"];
        let system_server = nameserver(SRV, vec![srv_rdata(0, 0, 9000, &system_target)]);
        let _servers = test_servers(vec![system_server]);
        crate::dnsapp::install(
            &crate::json::parse(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{}"]}}}}"#,
                resolver_server.port()
            ))
            .expect("config"),
        )
        .expect("resolver installs");
        let got = replace(
            AddressPortStrategy::SrvPortAndAddress,
            "_svc._tcp.example.test",
            1,
        );
        crate::dnsapp::install(&crate::json::parse("{}").expect("parses"))
            .expect("resolver clears");
        assert_eq!(
            got, None,
            "the system answer is not a fallback around a failing installed resolver"
        );
    }

    /// With no system nameserver readable at all, an installed resolver still answers: its transports do not depend on `/etc/resolv.conf` existing.
    #[test]
    fn an_srv_strategy_uses_the_installed_resolver_when_no_system_server_exists() {
        if !crate::conn::in_a_quiet_process(
            "address_port::tests::an_srv_strategy_uses_the_installed_resolver_when_no_system_server_exists",
        ) {
            return;
        }
        let target = ["resolver-edge", "example", "test"];
        let resolver_server = nameserver(SRV, vec![srv_rdata(0, 0, 9001, &target)]);
        let _servers = test_servers(vec![]);
        crate::dnsapp::install(
            &crate::json::parse(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{}"]}}}}"#,
                resolver_server.port()
            ))
            .expect("config"),
        )
        .expect("resolver installs");
        let got = replace(
            AddressPortStrategy::SrvPortAndAddress,
            "_svc._tcp.example.test",
            1,
        );
        crate::dnsapp::install(&crate::json::parse("{}").expect("parses"))
            .expect("resolver clears");
        assert_eq!(got, Some(("resolver-edge.example.test".to_owned(), 9001)));
    }

    /// Server selection mirrors the address lookups (`lookup_with`): a domain-matched server is asked before the config-order fallback, so a plain server listed first cannot win a name the matched server was configured for.
    #[test]
    fn a_domain_matched_server_is_asked_before_config_order_fallbacks() {
        if !crate::conn::in_a_quiet_process(
            "address_port::tests::a_domain_matched_server_is_asked_before_config_order_fallbacks",
        ) {
            return;
        }
        let wrong = ["wrong", "example", "test"];
        let right = ["right", "example", "test"];
        let general = nameserver(SRV, vec![srv_rdata(0, 0, 9000, &wrong)]);
        let matched = nameserver(SRV, vec![srv_rdata(0, 0, 9001, &right)]);
        let _servers = test_servers(vec![]);
        crate::dnsapp::install(
            &crate::json::parse(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{}", {{"address":"udp://127.0.0.1:{}","domains":["example.test"]}}]}}}}"#,
                general.port(),
                matched.port()
            ))
            .expect("config"),
        )
        .expect("resolver installs");
        let got = replace(
            AddressPortStrategy::SrvPortAndAddress,
            "_svc._tcp.example.test",
            1,
        );
        crate::dnsapp::install(&crate::json::parse("{}").expect("parses"))
            .expect("resolver clears");
        assert_eq!(
            got,
            Some(("right.example.test".to_owned(), 9001)),
            "the domain-matched server wins over the config-order fallback"
        );
    }

    /// An SRV record in a non-IN class is not an answer: the class is checked like the address path checks it.
    #[test]
    fn an_srv_record_in_another_class_is_refused() {
        if !crate::conn::in_a_quiet_process(
            "address_port::tests::an_srv_record_in_another_class_is_refused",
        ) {
            return;
        }
        let socket = UdpSocket::bind("127.0.0.1:0").expect("binds");
        let address = socket.local_addr().expect("has an address");
        let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
        let target = ["wrong", "example", "test"];
        let record = srv_rdata(0, 0, 9000, &target);
        std::thread::spawn(move || {
            loop {
                let mut query = vec![0u8; ANSWER_MAX];
                let Ok((read, from)) = socket.recv_from(&mut query) else {
                    return;
                };
                let mut answer = response(&query[..read], SRV, std::slice::from_ref(&record));
                let class_at = read + 2 + 2;
                answer[class_at] = 0;
                answer[class_at + 1] = 3;
                let _ = socket.send_to(&answer, from);
            }
        });
        let _servers = test_servers(vec![]);
        crate::dnsapp::install(
            &crate::json::parse(&format!(
                r#"{{"dns":{{"servers":["udp://127.0.0.1:{}"]}}}}"#,
                address.port()
            ))
            .expect("config"),
        )
        .expect("resolver installs");
        let got = replace(
            AddressPortStrategy::SrvPortAndAddress,
            "_svc._tcp.example.test",
            1,
        );
        crate::dnsapp::install(&crate::json::parse("{}").expect("parses"))
            .expect("resolver clears");
        assert_eq!(got, None, "a class-3 SRV record is not a usable answer");
    }

    #[test]
    fn an_srv_answer_can_replace_both_halves() {
        let target = ["edge", "example", "test"];
        let server = nameserver(SRV, vec![srv_rdata(0, 0, 9000, &target)]);
        let _servers = test_servers(vec![server]);
        assert_eq!(
            replace(
                AddressPortStrategy::SrvPortAndAddress,
                "_svc._tcp.example.test",
                1
            ),
            Some(("edge.example.test".to_owned(), 9000))
        );
    }

    #[test]
    fn the_lowest_priority_srv_record_wins() {
        let first = ["one", "example", "test"];
        let second = ["two", "example", "test"];
        let server = nameserver(
            SRV,
            vec![
                srv_rdata(10, 0, 7000, &first),
                srv_rdata(0, 0, 8000, &second),
            ],
        );
        let _servers = test_servers(vec![server]);
        assert_eq!(
            replace(
                AddressPortStrategy::SrvPortAndAddress,
                "_svc._tcp.example.test",
                1
            ),
            Some(("two.example.test".to_owned(), 8000))
        );
    }

    #[test]
    fn a_txt_answer_replaces_the_half_the_strategy_names() {
        let server = nameserver(TXT, vec![txt_rdata("127.0.0.1:8443")]);
        let _servers = test_servers(vec![server]);
        let host = "edge.example.test";

        assert_eq!(
            replace(AddressPortStrategy::TxtPortOnly, host, 1),
            Some((host.to_owned(), 8443))
        );
        assert_eq!(
            replace(AddressPortStrategy::TxtAddressOnly, host, 1),
            Some(("127.0.0.1".to_owned(), 1))
        );
        assert_eq!(
            replace(AddressPortStrategy::TxtPortAndAddress, host, 1),
            Some(("127.0.0.1".to_owned(), 8443))
        );
    }

    #[test]
    fn an_unusable_answer_leaves_the_configured_name() {
        let server = nameserver(TXT, vec![txt_rdata("not-a-host-port")]);
        let _servers = test_servers(vec![server]);
        assert_eq!(
            replace(
                AddressPortStrategy::TxtPortAndAddress,
                "edge.example.test",
                1
            ),
            None
        );
    }

    #[test]
    fn a_numeric_edge_and_a_none_strategy_are_never_queried() {
        assert_eq!(
            replace(AddressPortStrategy::SrvPortOnly, "127.0.0.1", 1),
            None
        );
        assert_eq!(
            replace(AddressPortStrategy::None, "_svc._tcp.example.test", 1),
            None
        );
    }
}

#[cfg(test)]
mod math_order2_cost {
    fn old_srv_query(service: &str, proto: &str, name: &str) -> String {
        format!("_{service}._{proto}.{name}.")
    }

    #[inline(never)]
    fn query_fast(service: &str, proto: &str, name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                super::srv_query(
                    std::hint::black_box(service),
                    std::hint::black_box(proto),
                    std::hint::black_box(name),
                )
                .len(),
            );
        }
        total
    }

    #[inline(never)]
    fn query_old(service: &str, proto: &str, name: &str, rounds: usize) -> usize {
        let mut total = 0usize;
        for _ in 0..rounds {
            total = total.wrapping_add(
                old_srv_query(
                    std::hint::black_box(service),
                    std::hint::black_box(proto),
                    std::hint::black_box(name),
                )
                .len(),
            );
        }
        total
    }

    #[test]
    fn the_srv_query_costs_the_three_labels() {
        let (service, proto, name) = ("svc", "tcp", "example.test");
        assert_eq!(
            query_fast(service, proto, name, 4),
            query_old(service, proto, name, 4)
        );
        assert_eq!(
            super::srv_query(service, proto, name),
            old_srv_query(service, proto, name)
        );
    }
}
