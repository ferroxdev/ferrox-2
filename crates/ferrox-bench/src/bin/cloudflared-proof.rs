#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::cloudflared::{
    self, CallTarget, CapnpMessage, ConnectRequest, ConnectResponse, Metadata,
    RegistrationClientInfo, RegistrationOptions, RegistrationRequest, TunnelAuth,
};

#[global_allocator]
static ALLOC: Counting = Counting;

const PROOF_SCALE: u64 = 4;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

struct Bench {
    checksum: u64,
    counts: Counts,
    time_ns: u128,
    cpu_ticks: u64,
}

fn fold(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn bytes_checksum(bytes: &[u8]) -> u64 {
    fold(FNV_OFFSET, bytes)
}

fn connect_request_checksum(request: &ConnectRequest) -> u64 {
    let mut hash = fold(FNV_OFFSET, request.dest.as_bytes());
    hash = fold(hash, &request.connection_type.to_le_bytes());
    hash = fold(hash, &(request.metadata.len() as u64).to_le_bytes());
    for metadata in &request.metadata {
        hash = fold(hash, metadata.key.as_bytes());
        hash = fold(hash, &[0xff]);
        hash = fold(hash, metadata.val.as_bytes());
        hash = fold(hash, &[0xff]);
    }
    hash
}

fn connect_response_checksum(response: &ConnectResponse) -> u64 {
    let mut hash = fold(FNV_OFFSET, response.error.as_bytes());
    hash = fold(hash, &[0xff]);
    hash = fold(hash, &(response.metadata.len() as u64).to_le_bytes());
    for metadata in &response.metadata {
        hash = fold(hash, metadata.key.as_bytes());
        hash = fold(hash, &[0xff]);
        hash = fold(hash, metadata.val.as_bytes());
        hash = fold(hash, &[0xff]);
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
    for _ in 0..iters * PROOF_SCALE {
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

fn main() {
    let request = ConnectRequest {
        dest: "https://edge.example.com/connect?source=proof".to_string(),
        connection_type: 1,
        metadata: vec![
            Metadata {
                key: "key-one".to_string(),
                val: "value-one".to_string(),
            },
            Metadata {
                key: "key-two".to_string(),
                val: "a longer metadata value".to_string(),
            },
        ],
    };
    let response = ConnectResponse {
        error: "connection refused by edge".to_string(),
        metadata: vec![
            Metadata {
                key: "server".to_string(),
                val: "cloudflared".to_string(),
            },
            Metadata {
                key: "region".to_string(),
                val: "eu-west".to_string(),
            },
        ],
    };
    let registration = RegistrationRequest {
        auth: TunnelAuth {
            account_tag: "account-tag-1234".to_string(),
            tunnel_secret: vec![0x5a; 32],
        },
        tunnel_id: [0x11; 16],
        conn_index: 2,
        options: RegistrationOptions {
            client: RegistrationClientInfo {
                client_id: [0x22; 16],
                features: vec!["feature-one".to_string(), "feature-two".to_string()],
                version: "2026.1.0".to_string(),
                arch: "arm64".to_string(),
            },
            origin_local_ip: vec![192, 0, 2, 1],
            replace_existing: true,
            compression_quality: 3,
            num_previous_attempts: 1,
        },
    };
    let session_id = [0x33; 16];
    let encoded_request = cloudflared::encode_connect_request(&request);
    let encoded_response = cloudflared::encode_connect_response(&response);
    let message_bytes = &encoded_request[8..];
    let scenario = std::env::args().nth(1).unwrap_or_default();
    match scenario.as_str() {
        "encode_connect_request" => {
            let iters = 25_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_connect_request(&request),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_connect_request", iters * PROOF_SCALE, &bench);
        }
        "encode_connect_response" => {
            let iters = 25_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_connect_response(&response),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_connect_response", iters * PROOF_SCALE, &bench);
        }
        "encode_bootstrap_return" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_bootstrap_return(7),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_bootstrap_return", iters * PROOF_SCALE, &bench);
        }
        "encode_bootstrap" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_bootstrap(9),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_bootstrap", iters * PROOF_SCALE, &bench);
        }
        "encode_register_call" => {
            let iters = 25_000;
            let bench = stateless(
                iters,
                || {
                    cloudflared::encode_register_call(
                        4,
                        &registration,
                        CallTarget::PromisedAnswer(1),
                    )
                },
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_register_call", iters * PROOF_SCALE, &bench);
        }
        "encode_unregister_call" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_unregister_call(5, CallTarget::ImportedCap(7)),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_unregister_call", iters * PROOF_SCALE, &bench);
        }
        "encode_unregister_udp_session_call" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || {
                    cloudflared::encode_unregister_udp_session_call(
                        6,
                        &session_id,
                        "udp session closed by peer",
                        CallTarget::PromisedAnswer(8),
                    )
                },
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report(
                "encode_unregister_udp_session_call",
                iters * PROOF_SCALE,
                &bench,
            );
        }
        "encode_finish" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_finish(10, true),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_finish", iters * PROOF_SCALE, &bench);
        }
        "encode_abort" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_abort("rpc question aborted"),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_abort", iters * PROOF_SCALE, &bench);
        }
        "encode_release" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_release(11, 2),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_release", iters * PROOF_SCALE, &bench);
        }
        "encode_register_udp_session_return" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_register_udp_session_return(12, "udp session failed"),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report(
                "encode_register_udp_session_return",
                iters * PROOF_SCALE,
                &bench,
            );
        }
        "encode_void_return" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_void_return(13),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report("encode_void_return", iters * PROOF_SCALE, &bench);
        }
        "encode_update_configuration_return" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::encode_update_configuration_return(14, 3, "invalid configuration"),
                |bytes: Vec<u8>| bytes_checksum(&bytes),
            );
            report(
                "encode_update_configuration_return",
                iters * PROOF_SCALE,
                &bench,
            );
        }
        "decode_connect_request" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::decode_connect_request(&encoded_request).expect("decodes"),
                |decoded: ConnectRequest| connect_request_checksum(&decoded),
            );
            report("decode_connect_request", iters * PROOF_SCALE, &bench);
        }
        "decode_connect_response" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || cloudflared::decode_connect_response(&encoded_response).expect("decodes"),
                |decoded: ConnectResponse| connect_response_checksum(&decoded),
            );
            report("decode_connect_response", iters * PROOF_SCALE, &bench);
        }
        "capnp_parse" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || CapnpMessage::parse(message_bytes).expect("parses"),
                |message: CapnpMessage| bytes_checksum(message.segment0().expect("segment zero")),
            );
            report("capnp_parse", iters * PROOF_SCALE, &bench);
        }
        "capnp_read" => {
            let iters = 50_000;
            let bench = stateless(
                iters,
                || {
                    let mut reader = std::io::Cursor::new(message_bytes);
                    CapnpMessage::read(&mut reader).expect("reads")
                },
                |message: CapnpMessage| bytes_checksum(message.segment0().expect("segment zero")),
            );
            report("capnp_read", iters * PROOF_SCALE, &bench);
        }
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    }
}
