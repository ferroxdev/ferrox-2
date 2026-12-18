#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::foxy::{Candidate, account, catalog, connectip, hpack, link, masque, pin};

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

fn connect_ip_h2() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let host = format!("{}.example", "b".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::connect_ip(
                &authority,
                &host,
                connectip::IpProto::Number(17),
                &bearer,
                &mut out,
            );
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_ip_qpack() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let host = format!("{}.example", "b".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::connect_ip_qpack(
                &authority,
                &host,
                connectip::IpProto::Any,
                &bearer,
                &mut out,
            );
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_ip_qpack_named() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let path = format!("/.well-known/masque/ip/{}/17/", "b".repeat(256));
    let headers: Vec<(String, String)> = (0..32)
        .map(|index| (format!("x-header-{index:02}"), format!("value-{index:02}")))
        .collect();
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            connectip::connect_ip_qpack_named(&authority, &path, &headers, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_ip_qpack_named_protocol() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let path = format!("/.well-known/masque/ip/{}/17/", "b".repeat(256));
    let protocol = b"cf-connect-ip";
    let headers: Vec<(String, String)> = (0..32)
        .map(|index| (format!("x-header-{index:02}"), format!("value-{index:02}")))
        .collect();
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            connectip::connect_ip_qpack_named_protocol(
                &authority, &path, protocol, &headers, &mut out,
            );
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn ip_path_v6() -> Bench {
    let host = "2001:db8::42".repeat(8);
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            connectip::ip_path(&host, connectip::IpProto::Number(17), &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn address_request_single() -> Bench {
    let address = [0x20u8; 16];
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            connectip::address_request(0x0102_0304_0506_0708, 6, &address, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn address_requests_batch() -> Bench {
    let v4 = [10u8, 0, 0, 1];
    let v6 = [0x20u8; 16];
    let entries = [
        (1u64, 4u8, &v4[..]),
        (0x0102_0304u64, 6, &v6[..]),
        (1u64 << 30, 4, &v4[..]),
        (1u64 << 62, 6, &v6[..]),
    ];
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::address_requests(&entries, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn address_assign_encode() -> Bench {
    let assignments: Vec<connectip::Assigned> = (0..16u64)
        .map(|index| connectip::Assigned {
            request_id: index + 1,
            version: 4,
            address: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, index as u8],
            prefix: 32,
        })
        .collect();
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::address_assign_encode(&assignments, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn route_advert_encode() -> Bench {
    let routes: Vec<connectip::Route> = (0..8u8)
        .map(|index| {
            let mut first = [0u8; 16];
            let mut last = [0u8; 16];
            first[0] = 10;
            first[3] = index * 2;
            last[0] = 10;
            last[3] = index * 2;
            connectip::Route {
                first,
                last,
                version: 4,
                protocol: 0,
            }
        })
        .collect();
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::route_advert_encode(&routes, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn packet_encode() -> Bench {
    let packet = vec![0x45u8; 1200];
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::packet_encode(&packet, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn packet_encode_bare() -> Bench {
    let packet = vec![0x45u8; 1200];
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            connectip::packet_encode_bare(&packet, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn udp_datagram_v4() -> Bench {
    let source = [10u8, 0, 0, 1];
    let destination = [10u8, 0, 0, 2];
    let payload = vec![0x55u8; 1200];
    stateless(
        50_000,
        || {
            let datagram = connectip::UdpDatagram {
                source: &source,
                destination: &destination,
                source_port: 12345,
                destination_port: 443,
                payload: &payload,
            };
            let mut out = Vec::new();
            connectip::udp_datagram(&datagram, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn udp_datagram_v6() -> Bench {
    let source = [0x20u8; 16];
    let destination = [0x30u8; 16];
    let payload = vec![0x55u8; 1200];
    stateless(
        50_000,
        || {
            let datagram = connectip::UdpDatagram {
                source: &source,
                destination: &destination,
                source_port: 12345,
                destination_port: 443,
                payload: &payload,
            };
            let mut out = Vec::new();
            connectip::udp_datagram(&datagram, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn icmp_too_large_v4() -> Bench {
    let mut packet = vec![0u8; 1500];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&1500u16.to_be_bytes());
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    stateless(
        100_000,
        || connectip::icmp_too_large(&packet, 1280).expect("v4 answer"),
        |bytes| bytes_checksum(&bytes),
    )
}

fn icmp_too_large_v6() -> Bench {
    let mut packet = vec![0u8; 1400];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&1360u16.to_be_bytes());
    packet[6] = 17;
    packet[8..24].copy_from_slice(&[0x20u8; 16]);
    packet[24..40].copy_from_slice(&[0x30u8; 16]);
    stateless(
        100_000,
        || connectip::icmp_too_large(&packet, 1280).expect("v6 answer"),
        |bytes| bytes_checksum(&bytes),
    )
}

fn udp_path_v6() -> Bench {
    let host = "2001:db8::42".repeat(8);
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            masque::udp_path(&host, 65535, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_udp_h2() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let host = format!("{}.example", "b".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            masque::connect_udp(&authority, &host, 443, &bearer, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_udp_h1() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let host = format!("{}.example", "b".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            masque::connect_udp_h1(&authority, &host, 443, &bearer, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn connect_udp_qpack() -> Bench {
    let authority = format!("{}.edge.example:443", "a".repeat(256));
    let host = format!("{}.example", "b".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            masque::connect_udp_qpack(&authority, &host, 443, &bearer, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn datagram_encode() -> Bench {
    let payload = vec![0x66u8; 1200];
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            masque::datagram_encode(&payload, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn huffman_encode_case() -> Bench {
    let text = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(32);
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            hpack::huffman_encode(text.as_bytes(), &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn huffman_decode_case() -> Bench {
    let text = "abcdefghijklmnopqrstuvwxyz0123456789".repeat(32);
    let mut coded = Vec::new();
    hpack::huffman_encode(text.as_bytes(), &mut coded);
    stateless(
        20_000,
        || {
            let mut out = Vec::new();
            hpack::huffman_decode(&coded, &mut out).expect("decodes");
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn qpack_field_case() -> Bench {
    let value = vec![b'v'; 512];
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            hpack::qpack_field(&mut out, "x-long-header-name", &value);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn hpack_connect_case() -> Bench {
    let target = format!("{}.example:443", "a".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            hpack::hpack_connect(&target, &bearer, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn qpack_connect_case() -> Bench {
    let target = format!("{}.example:443", "a".repeat(256));
    let bearer = "p".repeat(128);
    stateless(
        50_000,
        || {
            let mut out = Vec::new();
            hpack::qpack_connect(&target, &bearer, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn debug_checksum(value: &impl std::fmt::Debug) -> u64 {
    bytes_checksum(format!("{value:?}").as_bytes())
}

fn hawk_normalised_case() -> Bench {
    let body = vec![b'b'; 2048];
    stateless(
        100_000,
        || {
            account::hawk_normalised(
                "post",
                "/api/v1/token/refresh/with/some/path/segments/here",
                "vpn.mozilla.org",
                443,
                &body,
                u64::MAX,
                "nonce-0123456789",
            )
        },
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn signed_header_case() -> Bench {
    let body = vec![b'b'; 4096];
    let signed = account::Signed {
        method: "post",
        path: "/api/v1/token/refresh/with/some/path/segments/here",
        host: "vpn.mozilla.org",
        port: 443,
        body: &body,
        timestamp: u64::MAX,
        nonce: "nonce-0123456789",
    };
    let key = [0x5au8; 32];
    stateless(
        100_000,
        || signed.header("token-id-0123456789abcdef0123456789", &key),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn login_body_case() -> Bench {
    stateless(
        100_000,
        || {
            account::login_body(
                "user@example.test",
                "stretched-password-value",
                Some("email"),
            )
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn token_body_case() -> Bench {
    stateless(
        100_000,
        || account::token_body("fxa-credentials", Some("refresh-token-value")),
        |bytes| bytes_checksum(&bytes),
    )
}

fn escape_json_case() -> Bench {
    let value = "\"line\\n\\t\u{1f}\\\"".repeat(32);
    stateless(
        100_000,
        || account::escape_json(&value),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn catalog_fixture() -> Vec<Candidate> {
    use std::sync::Arc;
    (0..12u32)
        .map(|index| Candidate {
            host: Arc::from(format!("edge-{index:02}.example.test")),
            port: 443,
            country: "US".to_owned(),
            city: if index % 2 == 0 { "nyc" } else { "sf" }.to_owned(),
        })
        .collect()
}

fn catalog_country_case() -> Bench {
    let edges = catalog_fixture();
    stateless(
        100_000,
        || catalog::pinned(&edges, "us"),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_tier_case() -> Bench {
    let edges = catalog_fixture();
    stateless(
        100_000,
        || catalog::tier(&edges, "us", "nyc", 8),
        |selected| debug_checksum(&selected),
    )
}

fn link_percent_decode_case() -> Bench {
    let link = format!(
        "foxy://%61uthority.example?{}#%6eame%20here",
        (0..12)
            .map(|index| format!("key{index}=value%20{index}%2F%0Aline%25%3D%26more{index}"))
            .collect::<Vec<_>>()
            .join("&")
    );
    stateless(
        100_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn der_element(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    assert!(body.len() < 0x80);
    out.push(tag);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
}

fn pin_fixture() -> Vec<u8> {
    let spki_body = [0x5au8; 29];
    let mut spki = Vec::new();
    der_element(0x30, &spki_body, &mut spki);
    let mut tbs_body = Vec::new();
    der_element(0x02, &[1], &mut tbs_body);
    for index in 0..4u8 {
        der_element(0x30, &[index], &mut tbs_body);
    }
    tbs_body.extend_from_slice(&spki);
    let mut tbs = Vec::new();
    der_element(0x30, &tbs_body, &mut tbs);
    let mut leaf = Vec::new();
    der_element(0x30, &tbs, &mut leaf);
    leaf
}

fn spki_pin_case() -> Bench {
    let leaf = pin_fixture();
    stateless(
        100_000,
        || pin::spki_pin(&leaf).expect("leaf has spki"),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_else(|| {
        eprintln!("usage: foxy-proof <scenario>");
        std::process::exit(2);
    });
    if args.next().is_some() {
        eprintln!("usage: foxy-proof <scenario>");
        std::process::exit(2);
    }
    let (name, iters, bench) = match scenario.as_str() {
        "hawk_normalised" => ("hawk_normalised", 500_000, hawk_normalised_case()),
        "signed_header" => ("signed_header", 100_000, signed_header_case()),
        "login_body" => ("login_body", 100_000, login_body_case()),
        "token_body" => ("token_body", 100_000, token_body_case()),
        "escape_json" => ("escape_json", 100_000, escape_json_case()),
        "catalog_country" => ("catalog_country", 100_000, catalog_country_case()),
        "catalog_tier" => ("catalog_tier", 100_000, catalog_tier_case()),
        "link_percent_decode" => ("link_percent_decode", 100_000, link_percent_decode_case()),
        "spki_pin" => ("spki_pin", 100_000, spki_pin_case()),
        "connect_ip_h2" => ("connect_ip_h2", 50_000, connect_ip_h2()),
        "connect_ip_qpack" => ("connect_ip_qpack", 50_000, connect_ip_qpack()),
        "connect_ip_qpack_named" => ("connect_ip_qpack_named", 20_000, connect_ip_qpack_named()),
        "connect_ip_qpack_named_protocol" => (
            "connect_ip_qpack_named_protocol",
            20_000,
            connect_ip_qpack_named_protocol(),
        ),
        "ip_path_v6" => ("ip_path_v6", 100_000, ip_path_v6()),
        "address_request_single" => ("address_request_single", 100_000, address_request_single()),
        "address_requests_batch" => ("address_requests_batch", 50_000, address_requests_batch()),
        "address_assign_encode" => ("address_assign_encode", 50_000, address_assign_encode()),
        "route_advert_encode" => ("route_advert_encode", 50_000, route_advert_encode()),
        "packet_encode" => ("packet_encode", 50_000, packet_encode()),
        "packet_encode_bare" => ("packet_encode_bare", 50_000, packet_encode_bare()),
        "udp_datagram_v4" => ("udp_datagram_v4", 50_000, udp_datagram_v4()),
        "udp_datagram_v6" => ("udp_datagram_v6", 50_000, udp_datagram_v6()),
        "icmp_too_large_v4" => ("icmp_too_large_v4", 100_000, icmp_too_large_v4()),
        "icmp_too_large_v6" => ("icmp_too_large_v6", 100_000, icmp_too_large_v6()),
        "udp_path_v6" => ("udp_path_v6", 100_000, udp_path_v6()),
        "connect_udp_h2" => ("connect_udp_h2", 50_000, connect_udp_h2()),
        "connect_udp_h1" => ("connect_udp_h1", 50_000, connect_udp_h1()),
        "connect_udp_qpack" => ("connect_udp_qpack", 50_000, connect_udp_qpack()),
        "datagram_encode" => ("datagram_encode", 50_000, datagram_encode()),
        "huffman_encode" => ("huffman_encode", 20_000, huffman_encode_case()),
        "huffman_decode" => ("huffman_decode", 20_000, huffman_decode_case()),
        "qpack_field" => ("qpack_field", 50_000, qpack_field_case()),
        "hpack_connect" => ("hpack_connect", 50_000, hpack_connect_case()),
        "qpack_connect" => ("qpack_connect", 50_000, qpack_connect_case()),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
