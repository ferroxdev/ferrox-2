#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::b64;
use ferrox_core::foxy::{
    Candidate, EdgeStrikes, Health, Pass, Refusals, Verdict, account, catalog, connectip, frames,
    hpack, link, masque, pin,
};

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

fn code_body_case() -> Bench {
    stateless(
        100_000,
        || account::code_body("123456"),
        |bytes| bytes_checksum(&bytes),
    )
}

fn body_escape_case() -> Bench {
    stateless(
        100_000,
        || account::body(&[("k", "a\"b\\c\nd"), ("e", "")]),
        |bytes| bytes_checksum(&bytes),
    )
}

fn body_unicode_case() -> Bench {
    stateless(
        100_000,
        || account::body(&[("email", "ï@example.com")]),
        |bytes| bytes_checksum(&bytes),
    )
}

fn token_body_short_case() -> Bench {
    stateless(
        100_000,
        || account::token_body("fxa-credentials", None),
        |bytes| bytes_checksum(&bytes),
    )
}

fn login_body_escape_case() -> Bench {
    stateless(
        100_000,
        || account::login_body("u\"s\\er\n@example.test", "p\"w\\d", Some("email")),
        |bytes| bytes_checksum(&bytes),
    )
}

fn escape_json_case(value: &str, iters: u64) -> Bench {
    stateless(
        iters,
        || account::escape_json(value),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn escape_json_into_case(value: &str, iters: u64) -> Bench {
    stateless(
        iters,
        || {
            let mut out = String::new();
            account::escape_json_into(value, &mut out);
            out
        },
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn catalog_fixture(count: u32) -> Vec<Candidate> {
    use std::sync::Arc;
    (0..count)
        .map(|index| Candidate {
            host: Arc::from(format!("edge-{index:02}.example.test")),
            port: 443,
            country: (if index % 32 == 0 { "US" } else { "DE" }).into(),
            city: (if index % 32 == 0 { "nyc" } else { "berlin" }).into(),
        })
        .collect()
}

fn catalog_country_case() -> Bench {
    let edges = catalog_fixture(12);
    stateless(
        100_000,
        || catalog::pinned(&edges, "us"),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_country_wide_case() -> Bench {
    let edges = catalog_fixture(96);
    stateless(
        100_000,
        || catalog::pinned(&edges, "us"),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_country_huge_case() -> Bench {
    let edges = catalog_fixture(256);
    stateless(
        20_000,
        || catalog::pinned(&edges, "us"),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_tier_case() -> Bench {
    let edges = catalog_fixture(12);
    stateless(
        100_000,
        || catalog::tier(&edges, "us", "nyc", 8),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_tier_wide_case() -> Bench {
    let edges = catalog_fixture(96);
    stateless(
        100_000,
        || catalog::tier(&edges, "us", "nyc", 8),
        |selected| debug_checksum(&selected),
    )
}

fn catalog_tier_huge_case() -> Bench {
    let edges = catalog_fixture(256);
    stateless(
        20_000,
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

fn link_parse_plain_case() -> Bench {
    let link = "foxy://edge.example/path?key=value&other=plain";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_long_case() -> Bench {
    let authority = format!("{}.edge.example", "a".repeat(512));
    let value = "b".repeat(1024);
    let link = format!("foxy://{authority}/{}?key={value}", "c".repeat(512));
    stateless(
        50_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_long_escapes_case() -> Bench {
    let value = "%61".repeat(22);
    let link = format!("foxy://edge.example/path?key={value}");
    stateless(
        100_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_long_escapes_overflow_case() -> Bench {
    let value = format!("{}%61%61%61%61%61%61%61%61%61%61%61", "b".repeat(54));
    let link = format!("foxy://edge.example/path?key={value}");
    stateless(
        100_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_authority_only_case() -> Bench {
    let link = "foxy://edge.example?";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_name_only_case() -> Bench {
    let link = "foxy://edge.example/path#home%20name";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_authority_and_name_case() -> Bench {
    let link = "foxy://%65dge.example/path#home%20name";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_plain_params_case() -> Bench {
    let query = (0..32)
        .map(|index| format!("key{index:02}=value{index:02}"))
        .collect::<Vec<_>>()
        .join("&");
    let link = format!("foxy://edge.example/path?{query}");
    stateless(
        50_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_unicode_case() -> Bench {
    let link = "foxy://%65dge.example/%E2%82%AC%20path?q=%E2%82%AC%20value#%C3%A9";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_many_params_case() -> Bench {
    let query = (0..64)
        .map(|index| format!("key{index:02}=value%20{index:02}%2F%0Aline%25"))
        .collect::<Vec<_>>()
        .join("&");
    let link = format!("foxy://edge.example/path?{query}");
    stateless(
        50_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_authority_escapes_case() -> Bench {
    let link = "foxy://%61%75%74%68%6f%72%69%74%79%2e%65%78%61%6d%70%6c%65/path?k=v";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_fragment_escapes_case() -> Bench {
    let link = "foxy://edge.example/path?k=v#%6e%61%6d%65%20%68%65%72%65%2f%25";
    stateless(
        100_000,
        || link::FoxyLink::parse(link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn login_body_short_case() -> Bench {
    stateless(
        100_000,
        || account::login_body("u@e.test", "pw", Some("email")),
        |bytes| bytes_checksum(&bytes),
    )
}

fn login_body_no_method_case() -> Bench {
    stateless(
        100_000,
        || account::login_body("u@e.test", "pw", None),
        |bytes| bytes_checksum(&bytes),
    )
}

fn login_body_long_case() -> Bench {
    let email = format!("{}@example.test", "a".repeat(512));
    let password = "b".repeat(512);
    stateless(
        50_000,
        || account::login_body(&email, &password, Some("email")),
        |bytes| bytes_checksum(&bytes),
    )
}

fn login_body_unicode_case() -> Bench {
    stateless(
        100_000,
        || account::login_body("usér@example.test", "pässwörd", Some("email")),
        |bytes| bytes_checksum(&bytes),
    )
}

fn token_body_long_case() -> Bench {
    let grant = "fxa-credentials";
    let refresh = "r".repeat(1024);
    stateless(
        50_000,
        || account::token_body(grant, Some(&refresh)),
        |bytes| bytes_checksum(&bytes),
    )
}

fn hawk_normalised_ascii_case() -> Bench {
    let body = vec![b'b'; 128];
    stateless(
        100_000,
        || {
            account::hawk_normalised(
                "get",
                "/api/v1/token/refresh",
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

fn hawk_normalised_unicode_case() -> Bench {
    let body = vec![b'b'; 256];
    stateless(
        100_000,
        || {
            account::hawk_normalised(
                "post",
                "/api/v1/tökén/refrésh",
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

fn signed_header_short_case() -> Bench {
    let body = vec![b'b'; 128];
    let signed = account::Signed {
        method: "get",
        path: "/api/v1/token/refresh",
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

fn signed_header_long_case() -> Bench {
    let body = vec![b'b'; 8192];
    let signed = account::Signed {
        method: "post",
        path: "/api/v1/token/refresh/with/a/longer/path/that/keeps/going/for/a/while",
        host: "vpn.mozilla.org",
        port: 443,
        body: &body,
        timestamp: u64::MAX,
        nonce: "nonce-0123456789abcdef0123456789abcdef",
    };
    let key = [0x5au8; 32];
    stateless(
        50_000,
        || signed.header("token-id-0123456789abcdef0123456789", &key),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn jwt_expiry_case() -> Bench {
    let mut payload = String::from("{\"exp\":1893456000,\"sub\":\"proof");
    while (payload.len() + 2) % 3 != 0 {
        payload.push('x');
    }
    payload.push_str("\"}");
    let token = format!("header.{}.signature", b64::encode(payload.as_bytes()));
    stateless(
        50_000,
        || account::jwt_expiry(&token),
        |value: Option<u64>| value.unwrap_or(u64::MAX),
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

fn escape_json_ascii_case() -> Bench {
    let value = "a\"b\\c\nd\te\r".repeat(16);
    escape_json_case(&value, 100_000)
}

fn escape_json_control_case() -> Bench {
    let value = "\u{0}\u{1}\u{1f}\t\n".repeat(32);
    escape_json_case(&value, 100_000)
}

fn escape_json_unicode_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(24);
    escape_json_case(&value, 100_000)
}

fn escape_json_long_case() -> Bench {
    let value = "a\"b\\c\nd\te\r".repeat(128);
    escape_json_case(&value, 100_000)
}

fn escape_json_sparse_case() -> Bench {
    let value = format!("{}\"{}", "a".repeat(240), "b".repeat(240));
    escape_json_case(&value, 100_000)
}

fn escape_json_into_ascii_case() -> Bench {
    let value = "a\"b\\c\nd\te\r".repeat(16);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_control_case() -> Bench {
    let value = "\u{0}\u{1}\u{1f}\t\n".repeat(32);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_unicode_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(24);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_long_case() -> Bench {
    let value = "a\"b\\c\nd\te\r".repeat(128);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_sparse_case() -> Bench {
    let value = format!("{}\"{}", "a".repeat(240), "b".repeat(240));
    escape_json_into_case(&value, 100_000)
}

fn escape_json_control_long_case() -> Bench {
    let value = "\u{0}\u{1}\u{1f}\t\n".repeat(128);
    escape_json_case(&value, 100_000)
}

fn escape_json_unicode_long_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(96);
    escape_json_case(&value, 100_000)
}

fn escape_json_sparse_long_case() -> Bench {
    let value = format!("{}\"{}", "a".repeat(1024), "b".repeat(1024));
    escape_json_case(&value, 100_000)
}

fn escape_json_into_control_long_case() -> Bench {
    let value = "\u{0}\u{1}\u{1f}\t\n".repeat(128);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_unicode_long_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(96);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_into_sparse_long_case() -> Bench {
    let value = format!("{}\"{}", "a".repeat(1024), "b".repeat(1024));
    escape_json_into_case(&value, 100_000)
}

fn escape_json_unicode_short_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(8);
    escape_json_case(&value, 100_000)
}

fn escape_json_into_unicode_short_case() -> Bench {
    let value = "plain-€-😀-\"-line\n\t".repeat(8);
    escape_json_into_case(&value, 100_000)
}

fn escape_json_sparse_short_case() -> Bench {
    let value = format!("{}\"{}", "a".repeat(96), "b".repeat(96));
    escape_json_case(&value, 100_000)
}

fn hkdf_expand_case(info: &str, want: usize, iters: u64) -> Bench {
    let prk = account::hkdf_extract(b"foxy hkdf proof ikm", b"foxy hkdf proof salt");
    stateless(
        iters,
        || account::hkdf_expand(&prk, info.as_bytes(), want),
        |bytes| bytes_checksum(&bytes),
    )
}

fn hkdf_expand_32_case() -> Bench {
    hkdf_expand_case("authPW", 32, 100_000)
}

fn hkdf_expand_64_case() -> Bench {
    hkdf_expand_case("sessionToken", 64, 100_000)
}

fn hkdf_expand_96_case() -> Bench {
    hkdf_expand_case("foxy-proof-info", 96, 100_000)
}

fn hkdf_expand_42_case() -> Bench {
    hkdf_expand_case("f0f1f2f3f4f5f6f7f8f9", 42, 100_000)
}

fn hkdf_expand_256_case() -> Bench {
    hkdf_expand_case("foxy-proof-info-for-a-wider-expansion", 256, 50_000)
}

fn hawk_credentials_case(token: &str, iters: u64) -> Bench {
    stateless(
        iters,
        || account::hawk_credentials(token),
        |result| debug_checksum(&result),
    )
}

fn hawk_credentials_64_case() -> Bench {
    let token = "0123456789abcdef".repeat(4);
    hawk_credentials_case(&token, 100_000)
}

fn hawk_credentials_128_case() -> Bench {
    let token = "0123456789abcdef".repeat(8);
    hawk_credentials_case(&token, 100_000)
}

fn hawk_credentials_256_case() -> Bench {
    let token = "0123456789abcdef".repeat(16);
    hawk_credentials_case(&token, 100_000)
}

fn allowance_line_case(left: u64, limit: Option<u64>, reset: Option<u64>, iters: u64) -> Bench {
    let pass = Pass {
        token: std::sync::Arc::from(""),
        expires_at: None,
        quota_remaining: Some(left),
        quota_reset: reset,
        quota_limit: limit,
    };
    stateless(
        iters,
        || pass.allowance_line(),
        |line| bytes_checksum(line.as_deref().unwrap_or("").as_bytes()),
    )
}

fn allowance_line_limit_case() -> Bench {
    allowance_line_case(4_294_967_296, Some(5_368_709_120), None, 100_000)
}

fn allowance_line_reset_case() -> Bench {
    allowance_line_case(1_610_612_736, None, Some(3_600), 100_000)
}

fn allowance_line_limit_reset_case() -> Bench {
    allowance_line_case((1 << 30) - 1, Some(5_368_709_120), Some(90), 100_000)
}

fn health_timeout_repeat_case() -> Bench {
    let mut health = Health::default();
    assert_eq!(health.timed_out("edge.example.com"), Verdict::Target);
    stateless(
        100_000,
        || health.timed_out("edge.example.com"),
        |verdict| matches!(verdict, Verdict::Target) as u64,
    )
}

fn health_timeout_ten_case() -> Bench {
    let targets = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "h.example",
        "i.example",
        "j.example",
    ];
    stateless(
        20_000,
        || {
            let mut health = Health::default();
            let mut verdict = Verdict::Target;
            for target in targets {
                verdict = health.timed_out(target);
            }
            matches!(verdict, Verdict::Session) as u64
        },
        |verdict| verdict,
    )
}

fn refusals_remember_many_case() -> Bench {
    let hosts = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "h.example",
    ];
    stateless(
        20_000,
        || {
            let mut refusals = Refusals::new(32);
            for (index, host) in hosts.iter().enumerate() {
                refusals.remember(index as u8, host, 443, 100);
            }
            refusals
        },
        |refusals| debug_checksum(&refusals),
    )
}

fn edge_strikes_note_many_case() -> Bench {
    let hosts = [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "e.example",
        "f.example",
        "g.example",
        "h.example",
    ];
    let lasted = std::time::Duration::from_secs(1);
    stateless(
        20_000,
        || {
            let mut strikes = EdgeStrikes::new(32);
            for host in hosts {
                strikes.note_end(host, 443, lasted, 100);
            }
            strikes
        },
        |strikes| debug_checksum(&strikes),
    )
}

fn hkdf_expand_long_info_case() -> Bench {
    let prk = account::hkdf_extract(b"foxy hkdf proof ikm", b"foxy hkdf proof salt");
    let info = "i".repeat(200);
    stateless(
        20_000,
        || account::hkdf_expand(&prk, info.as_bytes(), 96),
        |bytes| bytes_checksum(&bytes),
    )
}

fn hawk_credentials_300_case() -> Bench {
    let token = "0123456789abcdef".repeat(19);
    hawk_credentials_case(&token, 50_000)
}

fn auth_pw_long_email_case() -> Bench {
    let email = format!("{}@example.test", "a".repeat(300));
    stateless(
        1_000,
        || account::auth_pw(&email, "stretched-password-value"),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn hex_to_bytes_invalid_case() -> Bench {
    let token = format!("{}0f", "zz".repeat(99));
    stateless(
        100_000,
        || account::hex_to_bytes(&token),
        |bytes| bytes_checksum(&bytes),
    )
}

fn pins_parse_eight_case() -> Bench {
    let pins: Vec<String> = (0..8u8)
        .map(|index| format!("sha256/{}", b64::encode(&[index; 32])))
        .collect();
    stateless(
        50_000,
        || pin::Pins::parse(&pins),
        |parsed| debug_checksum(&parsed),
    )
}

fn pins_parse_checked_eight_case() -> Bench {
    let pins: Vec<String> = (0..8u8)
        .map(|index| format!("sha256/{}", b64::encode(&[index; 32])))
        .collect();
    stateless(
        50_000,
        || pin::Pins::parse_checked(&pins),
        |parsed| debug_checksum(&parsed),
    )
}

fn qpack_fields_many_case() -> Bench {
    let names: Vec<String> = (0..64).map(|index| format!("x-field-{index:02}")).collect();
    let fields: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "value")).collect();
    let mut block = Vec::new();
    hpack::qpack_literal_many(&fields, &mut block);
    stateless(
        20_000,
        || hpack::qpack_fields(&block).expect("valid qpack block"),
        |parsed| debug_checksum(&parsed),
    )
}

fn link_parse_long_escapes_large_case() -> Bench {
    let link = format!("foxy://edge.example/path#{}", "%61".repeat(60));
    stateless(
        50_000,
        || link::FoxyLink::parse(&link).expect("valid foxy link"),
        |parsed| debug_checksum(&parsed),
    )
}

fn address_assign_many_case() -> Bench {
    let assignments: Vec<connectip::Assigned> = (0..16u64)
        .map(|index| connectip::Assigned {
            request_id: index + 1,
            version: 4,
            address: [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, index as u8],
            prefix: 32,
        })
        .collect();
    let body = {
        let mut capsule = Vec::new();
        connectip::address_assign_encode(&assignments, &mut capsule);
        let (_, kind) = connectip::capsule_split(&capsule).expect("whole capsule");
        let connectip::Capsule::AddressAssign(body) = kind else {
            panic!("address assign capsule");
        };
        body.to_vec()
    };
    stateless(
        50_000,
        || {
            let mut into = Vec::new();
            connectip::address_assign(&body, &mut into).expect("valid assignments");
            into
        },
        |into| debug_checksum(&into),
    )
}

fn route_advert_many_case() -> Bench {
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
    let body = {
        let mut capsule = Vec::new();
        connectip::route_advert_encode(&routes, &mut capsule);
        let (_, kind) = connectip::capsule_split(&capsule).expect("whole capsule");
        let connectip::Capsule::RouteAdvert(body) = kind else {
            panic!("route advert capsule");
        };
        body.to_vec()
    };
    stateless(
        50_000,
        || {
            let mut into = Vec::new();
            connectip::route_advert(&body, &mut into).expect("valid routes");
            into
        },
        |into| debug_checksum(&into),
    )
}

fn datagram_prefix_wide_case() -> Bench {
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            connectip::datagram_prefix(u64::MAX, &mut out);
            out
        },
        |bytes| bytes_checksum(&bytes),
    )
}

fn authority_port_443_case() -> Bench {
    let candidate = Candidate {
        host: std::sync::Arc::from("edge.example.test"),
        port: 443,
        country: "US".into(),
        city: "nyc".into(),
    };
    stateless(
        100_000,
        || candidate.authority(),
        |text| bytes_checksum(text.as_bytes()),
    )
}

fn quic_varint_single_case() -> Bench {
    stateless(
        100_000,
        || {
            let mut out = Vec::new();
            frames::quic_varint(&mut out, 5);
            out
        },
        |bytes| bytes_checksum(&bytes),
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
        "escape_json_ascii" => ("escape_json_ascii", 100_000, escape_json_ascii_case()),
        "escape_json_control" => ("escape_json_control", 100_000, escape_json_control_case()),
        "escape_json_unicode" => ("escape_json_unicode", 100_000, escape_json_unicode_case()),
        "escape_json_long" => ("escape_json_long", 100_000, escape_json_long_case()),
        "escape_json_sparse" => ("escape_json_sparse", 100_000, escape_json_sparse_case()),
        "escape_json_into_ascii" => (
            "escape_json_into_ascii",
            100_000,
            escape_json_into_ascii_case(),
        ),
        "escape_json_into_control" => (
            "escape_json_into_control",
            100_000,
            escape_json_into_control_case(),
        ),
        "escape_json_into_unicode" => (
            "escape_json_into_unicode",
            100_000,
            escape_json_into_unicode_case(),
        ),
        "escape_json_into_long" => (
            "escape_json_into_long",
            100_000,
            escape_json_into_long_case(),
        ),
        "escape_json_into_sparse" => (
            "escape_json_into_sparse",
            100_000,
            escape_json_into_sparse_case(),
        ),
        "escape_json_control_long" => (
            "escape_json_control_long",
            100_000,
            escape_json_control_long_case(),
        ),
        "escape_json_unicode_long" => (
            "escape_json_unicode_long",
            100_000,
            escape_json_unicode_long_case(),
        ),
        "escape_json_sparse_long" => (
            "escape_json_sparse_long",
            100_000,
            escape_json_sparse_long_case(),
        ),
        "escape_json_into_control_long" => (
            "escape_json_into_control_long",
            100_000,
            escape_json_into_control_long_case(),
        ),
        "escape_json_into_unicode_long" => (
            "escape_json_into_unicode_long",
            100_000,
            escape_json_into_unicode_long_case(),
        ),
        "escape_json_into_sparse_long" => (
            "escape_json_into_sparse_long",
            100_000,
            escape_json_into_sparse_long_case(),
        ),
        "escape_json_unicode_short" => (
            "escape_json_unicode_short",
            100_000,
            escape_json_unicode_short_case(),
        ),
        "escape_json_into_unicode_short" => (
            "escape_json_into_unicode_short",
            100_000,
            escape_json_into_unicode_short_case(),
        ),
        "escape_json_sparse_short" => (
            "escape_json_sparse_short",
            100_000,
            escape_json_sparse_short_case(),
        ),
        "hkdf_expand_32" => ("hkdf_expand_32", 100_000, hkdf_expand_32_case()),
        "hkdf_expand_64" => ("hkdf_expand_64", 100_000, hkdf_expand_64_case()),
        "hkdf_expand_96" => ("hkdf_expand_96", 100_000, hkdf_expand_96_case()),
        "hkdf_expand_42" => ("hkdf_expand_42", 100_000, hkdf_expand_42_case()),
        "hkdf_expand_256" => ("hkdf_expand_256", 50_000, hkdf_expand_256_case()),
        "hkdf_expand_long_info" => (
            "hkdf_expand_long_info",
            20_000,
            hkdf_expand_long_info_case(),
        ),
        "hawk_credentials_300" => ("hawk_credentials_300", 50_000, hawk_credentials_300_case()),
        "auth_pw_long_email" => ("auth_pw_long_email", 1_000, auth_pw_long_email_case()),
        "hex_to_bytes_invalid" => ("hex_to_bytes_invalid", 100_000, hex_to_bytes_invalid_case()),
        "pins_parse_eight" => ("pins_parse_eight", 50_000, pins_parse_eight_case()),
        "pins_parse_checked_eight" => (
            "pins_parse_checked_eight",
            50_000,
            pins_parse_checked_eight_case(),
        ),
        "hawk_credentials_64" => ("hawk_credentials_64", 100_000, hawk_credentials_64_case()),
        "hawk_credentials_128" => ("hawk_credentials_128", 100_000, hawk_credentials_128_case()),
        "hawk_credentials_256" => ("hawk_credentials_256", 100_000, hawk_credentials_256_case()),
        "allowance_line_limit" => ("allowance_line_limit", 100_000, allowance_line_limit_case()),
        "allowance_line_reset" => ("allowance_line_reset", 100_000, allowance_line_reset_case()),
        "allowance_line_limit_reset" => (
            "allowance_line_limit_reset",
            100_000,
            allowance_line_limit_reset_case(),
        ),
        "health_timeout_repeat" => (
            "health_timeout_repeat",
            100_000,
            health_timeout_repeat_case(),
        ),
        "health_timeout_ten" => ("health_timeout_ten", 20_000, health_timeout_ten_case()),
        "refusals_remember_many" => (
            "refusals_remember_many",
            20_000,
            refusals_remember_many_case(),
        ),
        "edge_strikes_note_many" => (
            "edge_strikes_note_many",
            20_000,
            edge_strikes_note_many_case(),
        ),
        "catalog_country" => ("catalog_country", 100_000, catalog_country_case()),
        "catalog_country_wide" => ("catalog_country_wide", 100_000, catalog_country_wide_case()),
        "catalog_country_huge" => ("catalog_country_huge", 20_000, catalog_country_huge_case()),
        "catalog_tier" => ("catalog_tier", 100_000, catalog_tier_case()),
        "catalog_tier_wide" => ("catalog_tier_wide", 100_000, catalog_tier_wide_case()),
        "catalog_tier_huge" => ("catalog_tier_huge", 20_000, catalog_tier_huge_case()),
        "link_percent_decode" => ("link_percent_decode", 100_000, link_percent_decode_case()),
        "spki_pin" => ("spki_pin", 100_000, spki_pin_case()),
        "link_parse_plain" => ("link_parse_plain", 100_000, link_parse_plain_case()),
        "link_parse_long" => ("link_parse_long", 50_000, link_parse_long_case()),
        "link_parse_unicode" => ("link_parse_unicode", 100_000, link_parse_unicode_case()),
        "link_parse_many_params" => (
            "link_parse_many_params",
            50_000,
            link_parse_many_params_case(),
        ),
        "link_parse_authority_escapes" => (
            "link_parse_authority_escapes",
            100_000,
            link_parse_authority_escapes_case(),
        ),
        "link_parse_fragment_escapes" => (
            "link_parse_fragment_escapes",
            100_000,
            link_parse_fragment_escapes_case(),
        ),
        "link_parse_long_escapes" => (
            "link_parse_long_escapes",
            100_000,
            link_parse_long_escapes_case(),
        ),
        "link_parse_long_escapes_overflow" => (
            "link_parse_long_escapes_overflow",
            100_000,
            link_parse_long_escapes_overflow_case(),
        ),
        "link_parse_long_escapes_large" => (
            "link_parse_long_escapes_large",
            50_000,
            link_parse_long_escapes_large_case(),
        ),
        "code_body" => ("code_body", 100_000, code_body_case()),
        "body_escape" => ("body_escape", 100_000, body_escape_case()),
        "body_unicode" => ("body_unicode", 100_000, body_unicode_case()),
        "token_body_short" => ("token_body_short", 100_000, token_body_short_case()),
        "login_body_escape" => ("login_body_escape", 100_000, login_body_escape_case()),
        "link_parse_authority_only" => (
            "link_parse_authority_only",
            100_000,
            link_parse_authority_only_case(),
        ),
        "link_parse_name_only" => ("link_parse_name_only", 100_000, link_parse_name_only_case()),
        "link_parse_authority_and_name" => (
            "link_parse_authority_and_name",
            100_000,
            link_parse_authority_and_name_case(),
        ),
        "link_parse_plain_params" => (
            "link_parse_plain_params",
            50_000,
            link_parse_plain_params_case(),
        ),
        "login_body_short" => ("login_body_short", 100_000, login_body_short_case()),
        "login_body_no_method" => ("login_body_no_method", 100_000, login_body_no_method_case()),
        "login_body_long" => ("login_body_long", 50_000, login_body_long_case()),
        "login_body_unicode" => ("login_body_unicode", 100_000, login_body_unicode_case()),
        "token_body_long" => ("token_body_long", 50_000, token_body_long_case()),
        "hawk_normalised_ascii" => (
            "hawk_normalised_ascii",
            100_000,
            hawk_normalised_ascii_case(),
        ),
        "hawk_normalised_unicode" => (
            "hawk_normalised_unicode",
            100_000,
            hawk_normalised_unicode_case(),
        ),
        "signed_header_short" => ("signed_header_short", 100_000, signed_header_short_case()),
        "signed_header_long" => ("signed_header_long", 50_000, signed_header_long_case()),
        "jwt_expiry" => ("jwt_expiry", 50_000, jwt_expiry_case()),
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
        "qpack_fields_many" => ("qpack_fields_many", 20_000, qpack_fields_many_case()),
        "address_assign_many" => ("address_assign_many", 50_000, address_assign_many_case()),
        "route_advert_many" => ("route_advert_many", 50_000, route_advert_many_case()),
        "datagram_prefix_wide" => ("datagram_prefix_wide", 100_000, datagram_prefix_wide_case()),
        "authority_port_443" => ("authority_port_443", 100_000, authority_port_443_case()),
        "quic_varint_single" => ("quic_varint_single", 100_000, quic_varint_single_case()),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
