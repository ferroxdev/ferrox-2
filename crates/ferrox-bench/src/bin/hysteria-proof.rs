#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::foxy::hpack;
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

fn debug_checksum<T: std::fmt::Debug>(value: &T) -> u64 {
    bytes_checksum(format!("{value:?}").as_bytes())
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

fn qpack_block(count: usize) -> Vec<u8> {
    let fields: Vec<(String, String)> = (0..count)
        .map(|index| (format!("h{index:02}"), format!("v{index:02}")))
        .collect();
    let names: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let mut all = vec![
        (":method", "GET"),
        (":path", "/index.html"),
        (":authority", "example.test"),
    ];
    all.extend(names);
    let mut block = Vec::new();
    hpack::qpack_literal_many(&all, &mut block);
    block
}

fn origin_raw(status: &str, generic: usize, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut text = format!("HTTP/1.1 {status}\r\n");
    for index in 0..generic {
        writeln!(&mut text, "h{index:02}: v{index:02}\r").unwrap();
    }
    text.push_str(extra);
    text.push_str("\r\n");
    let mut raw = text.into_bytes();
    raw.extend_from_slice(body);
    raw
}

fn origin_interim_raw() -> Vec<u8> {
    let mut text = String::from("HTTP/1.1 100 Continue\r\n");
    for index in 0..8 {
        writeln!(&mut text, "i{index:02}: v{index:02}\r").unwrap();
    }
    text.push_str("\r\n");
    let mut raw = text.into_bytes();
    raw.extend_from_slice(&origin_raw(
        "200 OK",
        32,
        "content-length: 64\r\n",
        &[0x63u8; 64],
    ));
    raw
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

fn v2_parse_h3_12_headers() -> Bench {
    let block = qpack_block(12);
    stateless(
        50_000,
        || v2::parse_h3_request(&block).unwrap(),
        |request| debug_checksum(&request),
    )
}

fn v2_parse_h3_32_headers() -> Bench {
    let block = qpack_block(32);
    stateless(
        30_000,
        || v2::parse_h3_request(&block).unwrap(),
        |request| debug_checksum(&request),
    )
}

fn v2_origin_length() -> Bench {
    let raw = origin_raw("200 OK", 32, "content-length: 256\r\n", &[0x62u8; 256]);
    stateless(
        30_000,
        || v2::parse_origin_response(&raw, "GET").unwrap(),
        |response| debug_checksum(&response),
    )
}

fn v2_origin_chunked() -> Bench {
    let raw = origin_raw(
        "200 OK",
        32,
        "transfer-encoding: chunked\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
    );
    stateless(
        30_000,
        || v2::parse_origin_response(&raw, "GET").unwrap(),
        |response| debug_checksum(&response),
    )
}

fn v2_origin_eof() -> Bench {
    let raw = origin_raw("200 OK", 32, "", &[0x62u8; 128]);
    stateless(
        30_000,
        || v2::parse_origin_response(&raw, "GET").unwrap(),
        |response| debug_checksum(&response),
    )
}

fn v2_origin_head() -> Bench {
    let raw = origin_raw("200 OK", 32, "content-length: 256\r\n", b"");
    stateless(
        30_000,
        || v2::parse_origin_response(&raw, "HEAD").unwrap(),
        |response| debug_checksum(&response),
    )
}

fn v2_origin_204() -> Bench {
    let raw = origin_raw("204 No Content", 32, "", b"");
    stateless(
        30_000,
        || v2::parse_origin_response(&raw, "GET").unwrap(),
        |response| debug_checksum(&response),
    )
}

fn v2_origin_interim() -> Bench {
    let raw = origin_interim_raw();
    stateless(
        20_000,
        || v2::parse_origin_response(&raw, "GET").unwrap(),
        |response| debug_checksum(&response),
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
        "v2_parse_h3_12_headers" => ("v2_parse_h3_12_headers", 50_000, v2_parse_h3_12_headers()),
        "v2_parse_h3_32_headers" => ("v2_parse_h3_32_headers", 30_000, v2_parse_h3_32_headers()),
        "v2_origin_length" => ("v2_origin_length", 30_000, v2_origin_length()),
        "v2_origin_chunked" => ("v2_origin_chunked", 30_000, v2_origin_chunked()),
        "v2_origin_eof" => ("v2_origin_eof", 30_000, v2_origin_eof()),
        "v2_origin_head" => ("v2_origin_head", 30_000, v2_origin_head()),
        "v2_origin_204" => ("v2_origin_204", 30_000, v2_origin_204()),
        "v2_origin_interim" => ("v2_origin_interim", 20_000, v2_origin_interim()),
        "v1_client_hello" => ("v1_client_hello", 100_000, v1_client_hello()),
        "v1_server_hello" => ("v1_server_hello", 100_000, v1_server_hello()),
        "v1_client_request" => ("v1_client_request", 100_000, v1_client_request()),
        "v1_server_response" => ("v1_server_response", 100_000, v1_server_response()),
        "v1_udp_checked" => ("v1_udp_checked", 50_000, v1_udp_checked()),
        "v1_udp_unchecked" => ("v1_udp_unchecked", 30_000, v1_udp_unchecked()),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
