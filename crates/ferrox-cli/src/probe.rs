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
const TRACE_IP: &str = "104.16.132.229";
const TRACE_URL: &str = "https://www.cloudflare.com/cdn-cgi/trace";

fn proxy_args(
    front: &str,
    host: &str,
    port: u16,
    url: &str,
    connect_to: Option<&str>,
) -> Vec<String> {
    let mut args = vec!["-s".to_owned()];
    if front == "socks" {
        args.push(
            if connect_to.is_some() {
                "--socks5"
            } else {
                "--socks5-hostname"
            }
            .to_owned(),
        );
        args.push(format!("{host}:{port}"));
    } else {
        args.push("-x".to_owned());
        args.push(format!("http://{host}:{port}"));
    }
    if let Some(target) = connect_to {
        args.push("--connect-to".to_owned());
        args.push(format!("{TRACE_HOST}:443:{target}:443"));
    }
    args.push(url.to_owned());
    args
}

fn through_proxy(front: &str, host: &str, port: u16, url: &str, timeout: u64) -> String {
    curl(&proxy_args(front, host, port, url, None), timeout)
}

/// A trace whose connection target is a literal address: a network that answers
/// a private or loopback address for the trace name cannot fake this probe.
fn through_proxy_at(front: &str, host: &str, port: u16, url: &str, timeout: u64) -> String {
    curl(&proxy_args(front, host, port, url, Some(TRACE_IP)), timeout)
}

pub fn probe_front(front: &str, host: &str, port: u16, timeout: u64) -> String {
    through_proxy_at(front, host, port, TRACE_URL, timeout)
}

pub fn probe_plain(front: &str, host: &str, port: u16, timeout: u64) -> String {
    through_proxy(front, host, port, "http://example.com/", timeout)
}

/// Whether the local front accepts a connection, which separates a dead front
/// from a live one whose trace target the network blocks.
pub fn front_listening(host: &str, port: u16) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return false;
    };
    addresses.into_iter().any(|address| {
        std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(3)).is_ok()
    })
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
    fn a_trace_dials_a_literal_address_instead_of_the_name() {
        let args = proxy_args("socks", "127.0.0.1", 1080, TRACE_URL, Some(TRACE_IP));
        assert!(args.iter().any(|arg| arg == "--socks5"));
        assert!(!args.iter().any(|arg| arg == "--socks5-hostname"));
        let target = format!("{TRACE_HOST}:443:{TRACE_IP}:443");
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--connect-to", target.as_str()])
        );
    }

    #[test]
    fn a_plain_probe_still_lets_the_front_resolve() {
        let args = proxy_args("socks", "127.0.0.1", 1080, "http://example.com/", None);
        assert!(args.iter().any(|arg| arg == "--socks5-hostname"));
        assert!(!args.iter().any(|arg| arg == "--connect-to"));
    }
}
