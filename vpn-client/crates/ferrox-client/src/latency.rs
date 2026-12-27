//! Latency probes.
//!
//! Two numbers are useful and they mean different things: a TCP handshake to
//! the endpoint (does the server answer, and how far is it) and a real HTTP
//! delay through the running tunnel (does the whole path work). The first needs
//! no connection; the second needs the front, so it is reported only while the
//! selected profile is connected.

use crate::model::{Profile, Settings};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

const TCP_TIMEOUT: Duration = Duration::from_secs(4);
const HTTP_TIMEOUT: Duration = Duration::from_secs(6);

/// Milliseconds for a TCP handshake to `host:port`, or `None` when it fails. The resolve itself is budget-bounded on a worker thread: a stalling system resolver must not park the whole latency batch past the caller's timeout.
pub fn tcp_ping(host: &str, port: u16, timeout: Duration) -> Option<u32> {
    if host.is_empty() || port == 0 {
        return None;
    }
    let deadline = Instant::now() + timeout;
    let addresses: Vec<SocketAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let (tx, rx) = std::sync::mpsc::channel();
        let owned = host.to_owned();
        std::thread::spawn(move || {
            let _ = tx.send(
                (owned.as_str(), port)
                    .to_socket_addrs()
                    .map_or_default(std::iter::Iterator::collect),
            );
        });
        rx.recv_timeout(timeout).ok()?
    };
    let remaining = deadline.checked_duration_since(Instant::now())?;
    connect_any(&addresses, remaining)
}

/// Connects to every resolved address at once, so one blackholed family cannot
/// spend the whole budget before a reachable address is tried. The first
/// successful handshake wins and the caller's total wait stays `timeout`.
fn connect_any(addresses: &[SocketAddr], timeout: Duration) -> Option<u32> {
    let (tx, rx) = std::sync::mpsc::channel();
    for &address in addresses {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let started = Instant::now();
            let elapsed = ferrox_core::tcp::connect_timeout(&address, timeout)
                .ok()
                .map(|_| millis(started.elapsed()));
            let _ = tx.send(elapsed);
        });
    }
    drop(tx);
    let deadline = Instant::now() + timeout;
    let mut pending = addresses.len();
    while pending > 0 {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        match rx.recv_timeout(remaining) {
            Ok(Some(elapsed)) => return Some(elapsed),
            Ok(None) => pending -= 1,
            Err(_) => return None,
        }
    }
    None
}

/// Milliseconds until an HTTP response arrives through the local front.
pub fn http_delay(proxy_port: u16, url: &str, timeout: Duration) -> Option<u32> {
    let (host, port, path) = parse_http(url)?;
    let started = Instant::now();
    let mut stream = ferrox_core::tcp::connect_timeout(
        &SocketAddr::from((Ipv4Addr::LOCALHOST, proxy_port)),
        timeout,
    )
    .ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    stream.set_nodelay(true).ok()?;
    stream.write_all(&[5, 1, 0]).ok()?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).ok()?;
    if reply != [5, 0] {
        return None;
    }
    let mut request = vec![5, 1, 0];
    if host.parse::<Ipv4Addr>().is_ok() {
        request.push(1);
        request.extend_from_slice(&host.parse::<Ipv4Addr>().ok()?.octets());
    } else {
        request.push(3);
        request.push(host.len().min(255) as u8);
        request.extend_from_slice(&host.as_bytes()[..host.len().min(255)]);
    }
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).ok()?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).ok()?;
    if head[1] != 0 {
        return None;
    }
    let skip = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).ok()?;
            usize::from(length[0]) + 2
        }
        _ => return None,
    };
    let mut drain = vec![0u8; skip];
    stream.read_exact(&mut drain).ok()?;
    let get = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ferrox-client\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(get.as_bytes()).ok()?;
    let mut buffer = [0u8; 64];
    let read = stream.read(&mut buffer).ok()?;
    if read == 0 {
        return None;
    }
    Some(millis(started.elapsed()))
}

pub(crate) fn parse_http(url: &str) -> Option<(String, u16, String)> {
    if url.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return None;
    }
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_owned()),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('?')
        || authority.contains('#')
    {
        return None;
    }
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']')?;
        let port = if tail.is_empty() {
            default_port
        } else {
            tail.strip_prefix(':')?.parse().ok()?
        };
        (host.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), port.parse().ok()?),
            None => (authority.to_owned(), default_port),
        }
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host, port, path))
}

fn millis(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

/// The number a profile row shows: the real delay through the front when the
/// selected profile is up, otherwise a TCP handshake to the endpoint.
pub fn measure(profile: &Profile, settings: &Settings, front: Option<u16>) -> Option<u32> {
    if let Some(port) = front
        && let Some(ms) = http_delay(port, &settings.latency_url, HTTP_TIMEOUT)
    {
        return Some(ms);
    }
    tcp_ping(&profile.address, profile.port, TCP_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// An unresolvable name returns `None` inside the timeout instead of parking in `getaddrinfo` past it.
    #[test]
    fn a_tcp_ping_unresolvable_name_stays_inside_the_budget() {
        let started = Instant::now();
        assert_eq!(
            tcp_ping("slow.invalid", 443, Duration::from_millis(200)),
            None
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "bounded by the caller budget: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_tcp_ping_measures_a_listening_socket() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        thread::spawn(move || {
            let _ = listener.accept();
        });
        let ms = tcp_ping("127.0.0.1", port, TCP_TIMEOUT);
        assert!(ms.is_some());
    }

    #[test]
    fn a_probe_url_with_controls_userinfo_or_no_port_is_refused() {
        assert!(parse_http("http://127.0.0.1:18080/x\r\nX-Injected: 1").is_none());
        assert!(parse_http("http://127.0.0.1:18080/x y").is_none());
        assert!(parse_http("http://user:pass@127.0.0.1:18080/").is_none());
        assert!(parse_http("http://127.0.0.1:0/").is_none());
        assert!(parse_http("http://127.0.0.1?x=1").is_none());
        assert_eq!(
            parse_http("http://[::1]:8443/p?q=1"),
            Some(("::1".to_owned(), 8443, "/p?q=1".to_owned()))
        );
        assert_eq!(
            parse_http("https://example.com"),
            Some(("example.com".to_owned(), 443, "/".to_owned()))
        );
    }

    #[test]
    fn a_blackholed_address_does_not_starve_a_reachable_one() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        thread::spawn(move || {
            let _ = listener.accept();
        });
        let addresses = [
            SocketAddr::from(([192, 0, 2, 1], 9)),
            SocketAddr::from(([127, 0, 0, 1], port)),
        ];
        let started = Instant::now();
        assert!(connect_any(&addresses, Duration::from_millis(500)).is_some());
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn a_tcp_ping_reports_a_closed_port_as_none() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        assert!(tcp_ping("127.0.0.1", port, Duration::from_millis(200)).is_none());
    }
}
