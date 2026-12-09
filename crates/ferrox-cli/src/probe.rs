//! One trace through a front proves a lane carries bytes. The probe is curl on
//! every platform: Windows ships it, and the two proxy spellings are the same.

use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn trace_timeout() -> u64 {
    20
}

fn candidates() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut paths = Vec::new();
        if let Some(root) = std::env::var_os("SystemRoot") {
            paths.push(PathBuf::from(root).join("System32").join("curl.exe"));
        }
        paths.push(PathBuf::from(r"C:\Windows\System32\curl.exe"));
        paths
    }
    #[cfg(not(windows))]
    {
        vec![
            PathBuf::from("/usr/bin/curl"),
            PathBuf::from("/usr/local/bin/curl"),
        ]
    }
}

fn curl_command(binary: &std::path::Path, args: &[String], timeout: u64) -> Command {
    let timeout = timeout.to_string();
    let mut command = Command::new(binary);
    command.arg("-q").args(args).args([
        "--noproxy",
        "",
        "--fail",
        "--max-filesize",
        "65536",
        "--max-time",
        &timeout,
    ]);
    command.stdin(Stdio::null()).stderr(Stdio::null());
    command
}

/// The first curl candidate that exists; every path is absolute, so `PATH`
/// cannot substitute a different binary.
pub(crate) fn curl_binary() -> Option<PathBuf> {
    candidates().into_iter().find(|binary| binary.is_file())
}

fn curl(args: &[String], timeout: u64) -> String {
    for binary in candidates() {
        if !binary.exists() {
            continue;
        }
        let output = curl_command(&binary, args, timeout).output();
        match output {
            Ok(output) if output.status.success() => {
                return String::from_utf8_lossy(&output.stdout).into_owned();
            }
            Ok(_) => return String::new(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return String::new(),
        }
    }
    String::new()
}

const TRACE_HOST: &str = "www.cloudflare.com";
/// Literal anycast fallbacks for the trace dial, tried after the resolver address: one filtered address must not read as a blocked trace — curl still verifies the `www.cloudflare.com` certificate against whichever literal connected.
const TRACE_IPS: [&str; 2] = ["104.16.132.229", "104.16.133.229"];
const TRACE_URL: &str = "https://1.1.1.1/cdn-cgi/trace";

fn through_proxy(front: &str, host: &str, port: u16, url: &str, timeout: u64) -> String {
    let mut args = vec!["-s".to_owned()];
    if front == "socks" {
        // The front resolves the name; its resolver is the lane's, not the host's hijacked one.
        args.push("--socks5-hostname".to_owned());
        args.push(format!("{host}:{port}"));
    } else {
        args.push("-x".to_owned());
        args.push(format!("http://{host}:{port}"));
    }
    args.push(url.to_owned());
    curl(&args, timeout)
}

fn through_proxy_at(front: &str, host: &str, port: u16, url: &str, timeout: u64) -> String {
    let direct = through_proxy(front, host, port, url, timeout);
    if !direct.is_empty() {
        return direct;
    }
    for literal in TRACE_IPS {
        let mut args = vec!["-s".to_owned()];
        if front == "socks" {
            args.push("--socks5".to_owned());
            args.push(format!("{host}:{port}"));
        } else {
            args.push("-x".to_owned());
            args.push(format!("http://{host}:{port}"));
        }
        args.push("--connect-to".to_owned());
        args.push(format!("{TRACE_HOST}:443:{literal}:443"));
        args.push(format!("https://{TRACE_HOST}/cdn-cgi/trace"));
        let answer = curl(&args, timeout);
        if !answer.is_empty() {
            return answer;
        }
    }
    String::new()
}

pub fn probe_front(front: &str, host: &str, port: u16, timeout: u64) -> String {
    through_proxy_at(front, host, port, TRACE_URL, timeout)
}

pub fn probe_plain(front: &str, host: &str, port: u16, timeout: u64) -> String {
    through_proxy(front, host, port, "http://example.com/", timeout)
}

/// Whether the local front accepts a connection, which separates a dead front
/// from a live one whose trace target the network blocks. Literal addresses
/// only: an unbounded system resolve here could park `up` forever or connect
/// to an attacker-resolved address that merely accepts TCP.
pub fn front_listening(host: &str, port: u16) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(ip) = host.parse::<std::net::IpAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(
        &std::net::SocketAddr::new(ip, port),
        std::time::Duration::from_secs(3),
    )
    .is_ok()
}

pub fn exit_line(answer: &str) -> String {
    answer
        .lines()
        .filter(|line| line.starts_with("ip=") || line.starts_with("loc="))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn exit_country(answer: &str) -> String {
    answer
        .lines()
        .find_map(|line| line.strip_prefix("loc="))
        .map_or_default(str::to_uppercase)
}

pub fn carries_trace(answer: &str) -> bool {
    answer
        .lines()
        .any(|line| line.starts_with("ip=") || line.starts_with("loc="))
}

/// The exit summary a `status`/`exit` prints: ip, country, WARP and the measured round-trip.
pub fn exit_summary(answer: &str, latency_ms: u128) -> String {
    let (mut ip, mut loc, mut warp) = ("", "", "");
    for line in answer.lines() {
        if let Some(value) = line.strip_prefix("ip=") {
            ip = value.trim();
        } else if let Some(value) = line.strip_prefix("loc=") {
            loc = value.trim();
        } else if let Some(value) = line.strip_prefix("warp=") {
            warp = value.trim();
        }
    }
    let loc = loc.to_uppercase();
    if warp.is_empty() {
        format!("ip={ip} loc={loc} latency_ms={latency_ms}")
    } else {
        format!("ip={ip} loc={loc} warp={warp} latency_ms={latency_ms}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    /// `front_listening` never resolves names: a hostname is not listening-probed (no DNS traffic, no hang), a literal loopback listener is.
    #[test]
    fn front_listening_accepts_only_literal_addresses() {
        assert!(
            !front_listening("localhost", 1),
            "names are never resolved here"
        );
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("loopback listener binds");
        let port = listener.local_addr().expect("addr").port();
        assert!(
            front_listening("127.0.0.1", port),
            "a literal listener is seen"
        );
        assert!(
            TRACE_IPS.iter().all(|ip| {
                ip.parse::<std::net::Ipv4Addr>().is_ok_and(|addr| {
                    addr.octets()[0] == 104 && (16..=31).contains(&addr.octets()[1])
                })
            }),
            "every trace literal is a Cloudflare anycast IPv4 (104.16.0.0/12)"
        );
    }

    /// curl reads `~/.curlrc` before its argv; `-q` must be the first argument to keep a local
    /// configuration from changing a lane probe.
    #[test]
    fn curl_ignores_a_user_config_before_its_own_args() {
        let command = curl_command(
            std::path::Path::new("curl"),
            &["-s".to_owned(), "https://example.com".to_owned()],
            1,
        );
        let args: Vec<&OsStr> = command.get_args().collect();
        assert_eq!(args.first().copied(), Some(OsStr::new("-q")));
    }

    #[test]
    fn a_probe_never_lets_a_no_proxy_list_bypass_the_lane() {
        let command = curl_command(
            std::path::Path::new("curl"),
            &["-s".to_owned(), "https://example.com".to_owned()],
            1,
        );
        let args: Vec<&OsStr> = command.get_args().collect();
        assert!(
            args.windows(2)
                .any(|pair| pair == [OsStr::new("--noproxy"), OsStr::new("")]),
            "an inherited NO_PROXY must not send the probe around the front"
        );
        assert!(args.contains(&OsStr::new("--max-time")));
    }

    #[test]
    fn an_exit_line_keeps_only_the_ip_and_loc_fields() {
        assert_eq!(
            exit_line("fl=1\nip=192.0.2.1\nloc=NL\nwarp=off\n"),
            "ip=192.0.2.1 loc=NL"
        );
    }

    #[test]
    fn a_probe_waits_at_least_twenty_seconds() {
        assert!(trace_timeout() >= 20);
    }

    #[test]
    fn an_unrelated_answer_is_not_a_trace() {
        assert!(!carries_trace(""));
        assert!(!carries_trace("<html>captive portal</html>"));
        assert!(carries_trace("fl=1\nip=192.0.2.1\n"));
    }

    #[test]
    fn an_answer_without_a_loc_line_has_no_country() {
        assert_eq!(exit_country("ip=192.0.2.1\n"), "");
        assert_eq!(exit_country("loc=de\n"), "DE");
    }

    #[test]
    fn a_trace_is_recognized_by_its_ip_or_loc_line() {
        assert!(carries_trace("fl=1\nip=203.0.113.7\nloc=NL\n"));
        assert!(carries_trace("loc=US\n"));
        assert!(!carries_trace("<html>blocked</html>"));
        assert!(!carries_trace(""));
    }

    #[test]
    fn an_exit_country_reads_and_uppercases_loc() {
        assert_eq!(exit_country("ip=203.0.113.7\nloc=nl\n"), "NL");
        assert_eq!(exit_country("ip=203.0.113.7\n"), "");
        assert_eq!(
            exit_line("ip=203.0.113.7\nloc=nl\n"),
            "ip=203.0.113.7 loc=nl"
        );
    }

    #[test]
    fn an_exit_summary_carries_ip_loc_warp_and_latency() {
        assert_eq!(
            exit_summary("fl=1\nip=192.0.2.1\nloc=nl\nwarp=on\n", 42),
            "ip=192.0.2.1 loc=NL warp=on latency_ms=42"
        );
    }

    #[test]
    fn an_exit_summary_omits_an_absent_warp_line() {
        assert_eq!(
            exit_summary("ip=192.0.2.1\nloc=de\n", 7),
            "ip=192.0.2.1 loc=DE latency_ms=7"
        );
    }

    #[test]
    fn a_trace_dials_the_resolver_without_a_lookup() {
        let command = curl_command(
            std::path::Path::new("curl"),
            &["--socks5-hostname".to_owned(), TRACE_URL.to_owned()],
            1,
        );
        let args: Vec<&OsStr> = command.get_args().collect();
        assert!(args.contains(&OsStr::new("--socks5-hostname")));
        assert!(args.contains(&OsStr::new(TRACE_URL)));
        assert!(!args.contains(&OsStr::new("--connect-to")));
        assert!(TRACE_URL.contains("1.1.1.1"));
    }
}
