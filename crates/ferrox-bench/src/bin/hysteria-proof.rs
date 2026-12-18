#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::hysteria as v2;
use ferrox_core::hysteria_v1 as v1;

#[global_allocator]
static ALLOC: Counting = Counting;

struct Bench {
    checksum: u64,
    counts: Counts,
    time_ns: u128,
    cpu_ticks: u64,
}

fn bytes_checksum(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn cpu_ticks() -> u64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0;
    };
    let Some(end) = stat.rfind(')') else {
        return 0;
    };
    let mut fields = stat[end + 1..].split_whitespace().skip(11);
    let user = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let system = fields
        .next()
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    user.saturating_add(system)
}

fn status_kib(field: &str) -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(field) {
            return rest
                .trim()
                .trim_start_matches(':')
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn report(name: &str, iters: u64, bench: &Bench) {
    let rss = status_kib("VmRSS:");
    let hwm = status_kib("VmHWM:");
    let ops_per_sec = if bench.time_ns == 0 {
        0.0
    } else {
        iters as f64 * 1_000_000_000.0 / bench.time_ns as f64
    };
    println!(
        "{{\"scenario\":\"{name}\",\"iters\":{iters},\"checksum\":{},\"allocs\":{},\"alloc_bytes\":{},\"zeroed\":{},\"zeroed_bytes\":{},\"time_ns\":{},\"cpu_ticks\":{},\"rss_kib\":{rss},\"hwm_kib\":{hwm},\"ops_per_sec\":{ops_per_sec:.3}}}",
        bench.checksum,
        bench.counts.allocs,
        bench.counts.bytes,
        bench.counts.zeroed,
        bench.counts.zeroed_bytes,
        bench.time_ns,
        bench.cpu_ticks,
    );
}

fn stateless<R>(iters: u64, mut op: impl FnMut() -> R, hash: impl FnOnce(R) -> u64) -> Bench {
    let (result, counts) = measure(&mut op);
    let checksum = hash(result);
    let cpu0 = cpu_ticks();
    let started = Instant::now();
    for _ in 0..iters {
        let _ = black_box(op());
    }
    let time_ns = started.elapsed().as_nanos();
    let cpu_ticks = cpu_ticks().saturating_sub(cpu0);
    Bench {
        checksum,
        counts,
        time_ns,
        cpu_ticks,
    }
}

fn v2_tcp_request() -> Bench {
    let address = "example.test:443";
    let padding = [0x5au8; 64];
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_request(address, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_tcp_request_body() -> Bench {
    let address = "example.test:443";
    let padding = [0x5au8; 96];
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_request_body(address, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_tcp_response() -> Bench {
    let message = [0x41u8; 64];
    let padding = [0x5au8; 128];
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_response(true, &message, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_udp_checked() -> Bench {
    let payload = vec![0x6du8; 1200];
    let message = v2::UdpMessage {
        session: 0x0102_0304,
        packet: 7,
        frag: 0,
        frags: 1,
        address: "example.test:443",
        payload: &payload,
    };
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            v2::encode_udp(&message, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_udp_unchecked() -> Bench {
    let payload = vec![0x6du8; 4096];
    let message = v2::UdpMessage {
        session: 0x0102_0304,
        packet: 7,
        frag: 0,
        frags: 1,
        address: "example.test:443",
        payload: &payload,
    };
    stateless(
        30_000,
        || {
            let mut out = Vec::new();
            v2::encode_udp_unchecked(&message, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_h3_response_bodyless() -> Bench {
    let headers = [
        ("content-type", "text/plain"),
        ("cache-control", "no-store"),
        ("server", "ferrox"),
    ];
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v2::encode_h3_response(404, &headers, b"", &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_h3_response_body() -> Bench {
    let headers = [
        ("content-type", "application/octet-stream"),
        ("cache-control", "no-store"),
        ("server", "ferrox"),
        ("x-cover", "page"),
    ];
    let body = vec![0x63u8; 4096];
    stateless(
        30_000,
        || {
            let mut out = Vec::new();
            v2::encode_h3_response(200, &headers, &body, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_tcp_request_pad() -> Bench {
    let address = "example.test:443";
    let padding = vec![0x5au8; 4096];
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_request(address, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_tcp_request_body_large() -> Bench {
    let address = "a".repeat(512) + ":443";
    let padding = vec![0x5au8; 2048];
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_request_body(&address, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_tcp_response_large() -> Bench {
    let message = vec![0x41u8; 2048];
    let padding = vec![0x5au8; 4096];
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v2::encode_tcp_response(true, &message, &padding, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_udp_unchecked_large() -> Bench {
    let payload = vec![0x6du8; 16_384];
    let message = v2::UdpMessage {
        session: 0x0102_0304,
        packet: 7,
        frag: 0,
        frags: 1,
        address: "example.test:443",
        payload: &payload,
    };
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v2::encode_udp_unchecked(&message, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v2_h3_response_headers() -> Bench {
    let headers: Vec<(String, String)> = (0..64)
        .map(|index| (format!("x-header-{index:02}"), format!("value-{index:02}")))
        .collect();
    let refs: Vec<(&str, &str)> = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let body = vec![0x63u8; 1024];
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v2::encode_h3_response(200, &refs, &body, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_client_hello() -> Bench {
    let auth = vec![0x41u8; 64];
    let hello = v1::ClientHello {
        send_bps: 1_000_000,
        recv_bps: 2_000_000,
        auth: &auth,
    };
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v1::encode_client_hello(&hello, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_server_hello() -> Bench {
    let message = vec![0x42u8; 96];
    let hello = v1::ServerHello {
        ok: true,
        send_bps: 1_000_000,
        recv_bps: 2_000_000,
        message: &message,
    };
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v1::encode_server_hello(&hello, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_client_request() -> Bench {
    let payload = vec![0x43u8; 512];
    let request = v1::ClientRequest {
        udp: false,
        host: "example.test",
        port: 443,
    };
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v1::encode_client_request(&request, &payload, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_server_response() -> Bench {
    let message = vec![0x44u8; 128];
    let response = v1::ServerResponse {
        ok: true,
        udp_session_id: 0x0102_0304,
        message: &message,
    };
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            v1::encode_server_response(&response, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_udp_checked() -> Bench {
    let payload = vec![0x45u8; 512];
    let message = v1::UdpMessage {
        session: 0x0102_0304,
        host: "example.test",
        port: 443,
        packet: 7,
        frag: 0,
        frags: 1,
        payload: &payload,
    };
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            v1::encode_udp(&message, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_udp_unchecked() -> Bench {
    let payload = vec![0x45u8; 1024];
    let message = v1::UdpMessage {
        session: 0x0102_0304,
        host: "example.test",
        port: 443,
        packet: 7,
        frag: 0,
        frags: 1,
        payload: &payload,
    };
    stateless(
        30_000,
        || {
            let mut out = Vec::new();
            v1::encode_udp_unchecked(&message, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_client_request_large() -> Bench {
    let payload = vec![0x43u8; 8192];
    let request = v1::ClientRequest {
        udp: false,
        host: "example.test",
        port: 443,
    };
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v1::encode_client_request(&request, &payload, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_server_response_large() -> Bench {
    let message = vec![0x44u8; 4096];
    let response = v1::ServerResponse {
        ok: true,
        udp_session_id: 0x0102_0304,
        message: &message,
    };
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v1::encode_server_response(&response, &mut out).unwrap();
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn v1_udp_unchecked_large() -> Bench {
    let payload = vec![0x45u8; 8192];
    let message = v1::UdpMessage {
        session: 0x0102_0304,
        host: "example.test",
        port: 443,
        packet: 7,
        frag: 0,
        frags: 1,
        payload: &payload,
    };
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            v1::encode_udp_unchecked(&message, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn auth_request(auth: &str, cc_rx: u64, padding: &str) -> Vec<u8> {
    let mut out = Vec::new();
    v2::build_auth_request(auth, cc_rx, padding, &mut out);
    out
}

fn auth_response(udp: bool, cc_rx: u64, padding: &str) -> Vec<u8> {
    let mut out = Vec::new();
    v2::build_auth_response(udp, cc_rx, padding, &mut out);
    out
}

fn bool_case(iters: u64, block: &[u8], check: impl Fn(&[u8]) -> bool) -> Bench {
    stateless(iters, || check(black_box(block)), u64::from)
}

fn option_bool_case(iters: u64, block: &[u8], check: impl Fn(&[u8]) -> Option<bool>) -> Bench {
    stateless(
        iters,
        || check(black_box(block)),
        |value| match value {
            Some(true) => 1,
            Some(false) => 2,
            None => 3,
        },
    )
}

fn response_case(iters: u64, block: &[u8], check: impl Fn(&[u8]) -> Option<(bool, u64)>) -> Bench {
    stateless(
        iters,
        || check(black_box(block)),
        |value| match value {
            Some((udp, rate)) => u64::from(udp) | (rate << 1),
            None => u64::MAX,
        },
    )
}

fn v2_verify_auth_request() -> Bench {
    let block = auth_request("secret", 0, "");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request(block, "secret")
    })
}

fn v2_verify_auth_request_padding() -> Bench {
    let block = auth_request("secret", 1_310_720, "cover");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request(block, "secret")
    })
}

fn v2_verify_auth_request_long() -> Bench {
    let block = auth_request(
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789",
        123_456,
        "padding-padding-padding-padding-padding",
    );
    bool_case(50_000, &block, |block| {
        v2::verify_auth_request(
            block,
            "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789",
        )
    })
}

fn v2_verify_auth_request_any() -> Bench {
    let block = auth_request("second", 65_536, "");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request_any(block, &["first", "second", "third"])
    })
}

fn v2_verify_auth_request_any_single() -> Bench {
    let block = auth_request("only", 0, "");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request_any(block, &["only"])
    })
}

fn v2_verify_auth_request_any_many() -> Bench {
    let block = auth_request("token7", 1_048_576, "cover");
    bool_case(50_000, &block, |block| {
        v2::verify_auth_request_any(
            block,
            &[
                "token0", "token1", "token2", "token3", "token4", "token5", "token6", "token7",
            ],
        )
    })
}

fn v2_is_hysteria_auth_shape() -> Bench {
    let block = auth_request("secret", 0, "");
    bool_case(100_000, &block, v2::is_hysteria_auth_shape)
}

fn v2_is_hysteria_auth_shape_padding() -> Bench {
    let block = auth_request("secret", 131_072, "cover");
    bool_case(100_000, &block, v2::is_hysteria_auth_shape)
}

fn v2_is_hysteria_auth_shape_long() -> Bench {
    let block = auth_request(
        "abcdefghijklmnopqrstuvwxyz0123456789",
        4_194_304,
        "padding-padding-padding-padding",
    );
    bool_case(50_000, &block, v2::is_hysteria_auth_shape)
}

fn v2_read_auth_response() -> Bench {
    let block = auth_response(true, 0, "");
    option_bool_case(100_000, &block, v2::read_auth_response)
}

fn v2_read_auth_response_tcp() -> Bench {
    let block = auth_response(false, 65_536, "");
    option_bool_case(100_000, &block, v2::read_auth_response)
}

fn v2_read_auth_response_full_udp() -> Bench {
    let block = auth_response(true, 1_310_720, "cover");
    response_case(100_000, &block, v2::read_auth_response_full)
}

fn v2_read_auth_response_full_tcp() -> Bench {
    let block = auth_response(false, 0, "cover");
    response_case(100_000, &block, v2::read_auth_response_full)
}

fn v2_verify_auth_response() -> Bench {
    let block = auth_response(true, 123, "");
    bool_case(100_000, &block, v2::verify_auth_response)
}

fn v2_verify_auth_response_padding() -> Bench {
    let block = auth_response(false, 456, "cover");
    bool_case(100_000, &block, v2::verify_auth_response)
}

fn v2_verify_auth_request_wrong() -> Bench {
    let block = auth_request("secret", 65_536, "cover");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request(block, "wrong")
    })
}

fn v2_verify_auth_request_any_padding() -> Bench {
    let block = auth_request("second", 1_310_720, "padding-padding");
    bool_case(100_000, &block, |block| {
        v2::verify_auth_request_any(block, &["first", "second", "third"])
    })
}

fn v2_is_hysteria_auth_shape_long_plain() -> Bench {
    let block = auth_request(
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789",
        4_194_304,
        "",
    );
    bool_case(50_000, &block, v2::is_hysteria_auth_shape)
}

fn v2_read_auth_response_full_udp_plain() -> Bench {
    let block = auth_response(true, 0, "");
    response_case(100_000, &block, v2::read_auth_response_full)
}

fn v2_verify_auth_response_tcp_high() -> Bench {
    let block = auth_response(false, 1_310_720, "padding-padding");
    bool_case(100_000, &block, v2::verify_auth_response)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_else(|| {
        eprintln!("usage: hysteria-proof <scenario>");
        std::process::exit(2);
    });
    if args.next().is_some() {
        eprintln!("usage: hysteria-proof <scenario>");
        std::process::exit(2);
    }
    let (name, iters, bench) = match scenario.as_str() {
        "v2_tcp_request" => ("v2_tcp_request", 100_000, v2_tcp_request()),
        "v2_tcp_request_body" => ("v2_tcp_request_body", 100_000, v2_tcp_request_body()),
        "v2_tcp_response" => ("v2_tcp_response", 100_000, v2_tcp_response()),
        "v2_udp_checked" => ("v2_udp_checked", 50_000, v2_udp_checked()),
        "v2_udp_unchecked" => ("v2_udp_unchecked", 30_000, v2_udp_unchecked()),
        "v2_h3_response_bodyless" => (
            "v2_h3_response_bodyless",
            100_000,
            v2_h3_response_bodyless(),
        ),
        "v2_h3_response_body" => ("v2_h3_response_body", 30_000, v2_h3_response_body()),
        "v2_tcp_request_pad" => ("v2_tcp_request_pad", 20_000, v2_tcp_request_pad()),
        "v2_tcp_request_body_large" => (
            "v2_tcp_request_body_large",
            20_000,
            v2_tcp_request_body_large(),
        ),
        "v2_tcp_response_large" => ("v2_tcp_response_large", 20_000, v2_tcp_response_large()),
        "v2_udp_unchecked_large" => ("v2_udp_unchecked_large", 20_000, v2_udp_unchecked_large()),
        "v2_h3_response_headers" => ("v2_h3_response_headers", 20_000, v2_h3_response_headers()),
        "v1_client_hello" => ("v1_client_hello", 100_000, v1_client_hello()),
        "v1_server_hello" => ("v1_server_hello", 100_000, v1_server_hello()),
        "v1_client_request" => ("v1_client_request", 100_000, v1_client_request()),
        "v1_server_response" => ("v1_server_response", 100_000, v1_server_response()),
        "v1_udp_checked" => ("v1_udp_checked", 50_000, v1_udp_checked()),
        "v1_udp_unchecked" => ("v1_udp_unchecked", 30_000, v1_udp_unchecked()),
        "v1_client_request_large" => ("v1_client_request_large", 20_000, v1_client_request_large()),
        "v1_server_response_large" => (
            "v1_server_response_large",
            20_000,
            v1_server_response_large(),
        ),
        "v1_udp_unchecked_large" => ("v1_udp_unchecked_large", 20_000, v1_udp_unchecked_large()),
        "v2_verify_auth_request" => ("v2_verify_auth_request", 100_000, v2_verify_auth_request()),
        "v2_verify_auth_request_padding" => (
            "v2_verify_auth_request_padding",
            100_000,
            v2_verify_auth_request_padding(),
        ),
        "v2_verify_auth_request_long" => (
            "v2_verify_auth_request_long",
            50_000,
            v2_verify_auth_request_long(),
        ),
        "v2_verify_auth_request_any" => (
            "v2_verify_auth_request_any",
            100_000,
            v2_verify_auth_request_any(),
        ),
        "v2_verify_auth_request_any_single" => (
            "v2_verify_auth_request_any_single",
            100_000,
            v2_verify_auth_request_any_single(),
        ),
        "v2_verify_auth_request_any_many" => (
            "v2_verify_auth_request_any_many",
            50_000,
            v2_verify_auth_request_any_many(),
        ),
        "v2_is_hysteria_auth_shape" => (
            "v2_is_hysteria_auth_shape",
            100_000,
            v2_is_hysteria_auth_shape(),
        ),
        "v2_is_hysteria_auth_shape_padding" => (
            "v2_is_hysteria_auth_shape_padding",
            100_000,
            v2_is_hysteria_auth_shape_padding(),
        ),
        "v2_is_hysteria_auth_shape_long" => (
            "v2_is_hysteria_auth_shape_long",
            50_000,
            v2_is_hysteria_auth_shape_long(),
        ),
        "v2_read_auth_response" => ("v2_read_auth_response", 100_000, v2_read_auth_response()),
        "v2_read_auth_response_tcp" => (
            "v2_read_auth_response_tcp",
            100_000,
            v2_read_auth_response_tcp(),
        ),
        "v2_read_auth_response_full_udp" => (
            "v2_read_auth_response_full_udp",
            100_000,
            v2_read_auth_response_full_udp(),
        ),
        "v2_read_auth_response_full_tcp" => (
            "v2_read_auth_response_full_tcp",
            100_000,
            v2_read_auth_response_full_tcp(),
        ),
        "v2_verify_auth_response" => (
            "v2_verify_auth_response",
            100_000,
            v2_verify_auth_response(),
        ),
        "v2_verify_auth_response_padding" => (
            "v2_verify_auth_response_padding",
            100_000,
            v2_verify_auth_response_padding(),
        ),
        "v2_verify_auth_request_wrong" => (
            "v2_verify_auth_request_wrong",
            100_000,
            v2_verify_auth_request_wrong(),
        ),
        "v2_verify_auth_request_any_padding" => (
            "v2_verify_auth_request_any_padding",
            100_000,
            v2_verify_auth_request_any_padding(),
        ),
        "v2_is_hysteria_auth_shape_long_plain" => (
            "v2_is_hysteria_auth_shape_long_plain",
            50_000,
            v2_is_hysteria_auth_shape_long_plain(),
        ),
        "v2_read_auth_response_full_udp_plain" => (
            "v2_read_auth_response_full_udp_plain",
            100_000,
            v2_read_auth_response_full_udp_plain(),
        ),
        "v2_verify_auth_response_tcp_high" => (
            "v2_verify_auth_response_tcp_high",
            100_000,
            v2_verify_auth_response_tcp_high(),
        ),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
