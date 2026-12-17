#![allow(clippy::too_many_lines)]
#![allow(
    clippy::cast_precision_loss,
    reason = "counters become floats only for the printed rate"
)]

use std::collections::HashSet;
use std::hint::black_box;
use std::time::Instant;

use ferrox_core::alloc_count::{Counting, Counts, measure};
use ferrox_core::dns::{self, Answer, Edns, Question};

#[global_allocator]
static ALLOC: Counting = Counting;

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

fn option_bytes_checksum(bytes: Option<&[u8]>) -> u64 {
    match bytes {
        Some(bytes) => bytes_checksum(bytes),
        None => 0x9e37_79b9_7f4a_7c15,
    }
}

fn answer_checksum(answer: Option<&Answer>) -> u64 {
    let Some(answer) = answer else {
        return 0x9e37_79b9_7f4a_7c15;
    };
    let mut hash = fold(FNV_OFFSET, &answer.id.to_be_bytes());
    hash = fold(hash, &answer.rcode.to_be_bytes());
    hash = fold(hash, &[u8::from(answer.truncated)]);
    hash = fold(hash, &(answer.records.len() as u64).to_be_bytes());
    for record in &answer.records {
        hash = fold(hash, record.owner.as_bytes());
        hash = fold(hash, &record.kind.to_be_bytes());
        hash = fold(hash, &record.class.to_be_bytes());
        hash = fold(hash, &record.ttl.to_be_bytes());
        hash = fold(hash, &(record.rdata.len() as u64).to_be_bytes());
        hash = fold(hash, &record.rdata);
    }
    hash
}

fn names_checksum(names: Option<&HashSet<String>>) -> u64 {
    let Some(names) = names else {
        return 0x9e37_79b9_7f4a_7c15;
    };
    let mut ordered: Vec<&str> = names.iter().map(String::as_str).collect();
    ordered.sort_unstable();
    let mut hash = fold(FNV_OFFSET, &(ordered.len() as u64).to_be_bytes());
    for name in ordered {
        hash = fold(hash, name.as_bytes());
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

fn push_name(out: &mut Vec<u8>, name: &str) {
    if name == "." {
        out.push(0);
        return;
    }
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn packed_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    push_name(&mut out, name);
    out
}

fn query(name: &str, qtype: u16) -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    push_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn question(name: &str, qtype: u16) -> Question {
    let wire = query(name, qtype);
    dns::parse_query(&wire).expect("the question parses")
}

fn response(question: &str, qtype: u16, answers: u16) -> Vec<u8> {
    let mut out = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01];
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    push_name(&mut out, question);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

enum Owner<'a> {
    Pointer,
    Root,
    Name(&'a str),
}

fn push_record(out: &mut Vec<u8>, owner: &Owner<'_>, kind: u16, ttl: u32, rdata: &[u8]) {
    match owner {
        Owner::Pointer => out.extend_from_slice(&[0xc0, 0x0c]),
        Owner::Root => out.push(0),
        Owner::Name(name) => push_name(out, name),
    }
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
}

fn cname(target: &str) -> Vec<u8> {
    packed_name(target)
}

fn a_batch(count: usize) -> Vec<u8> {
    let mut msg = response("example.com", 1, count as u16);
    for index in 0..count {
        push_record(&mut msg, &Owner::Pointer, 1, 60, &[192, 0, 2, index as u8]);
    }
    msg
}

fn aaaa_batch(count: usize) -> Vec<u8> {
    let mut msg = response("example.com", 28, count as u16);
    for index in 0..count {
        let mut address = [0x20u8; 16];
        address[15] = index as u8;
        push_record(&mut msg, &Owner::Pointer, 28, 60, &address);
    }
    msg
}

fn mixed_batch() -> Vec<u8> {
    let mut msg = response("example.com", 1, 12);
    for index in 0..12usize {
        let owner = format!("h{index}.example.test");
        match index % 4 {
            0 => push_record(
                &mut msg,
                &Owner::Name(&owner),
                1,
                60,
                &[192, 0, 2, index as u8],
            ),
            1 => {
                let mut address = [0x20u8; 16];
                address[15] = index as u8;
                push_record(&mut msg, &Owner::Name(&owner), 28, 60, &address);
            }
            2 => {
                let target = format!("t{index}.example.test");
                push_record(&mut msg, &Owner::Name(&owner), 5, 60, &cname(&target));
            }
            _ => push_record(&mut msg, &Owner::Name(&owner), 16, 60, &[0x41; 32]),
        }
    }
    msg
}

fn long_owner_batch() -> Vec<u8> {
    let name = "abcdefghijklmnopqrstuvwxyz0123456789.abcdefghijklmnopqrstuvwxyz0123456789.abcdefghijklmnopqrstuvwxyz0123456789.abcdefghijklmnopqrstuvwxyz0123456789.abcdefghijklmnopqrstuvwxyz0123456789";
    let mut msg = response(name, 1, 8);
    for index in 0..8usize {
        push_record(&mut msg, &Owner::Pointer, 1, 60, &[192, 0, 2, index as u8]);
    }
    msg
}

fn uppercase_batch() -> Vec<u8> {
    let mut msg = response("EXAMPLE.COM", 1, 8);
    for index in 0..8usize {
        push_record(
            &mut msg,
            &Owner::Name("WWW.EXAMPLE.TEST"),
            1,
            60,
            &[192, 0, 2, index as u8],
        );
    }
    msg
}

fn root_answer() -> Vec<u8> {
    let mut msg = response(".", 1, 1);
    push_record(&mut msg, &Owner::Root, 1, 60, &[192, 0, 2, 1]);
    msg
}

fn txt_batch() -> Vec<u8> {
    let mut msg = response("example.com", 16, 12);
    for _ in 0..12 {
        push_record(&mut msg, &Owner::Pointer, 16, 60, &[0x41; 32]);
    }
    msg
}

fn cname_batch() -> Vec<u8> {
    let mut msg = response("example.com", 5, 8);
    for index in 0..8usize {
        let target = format!("target{index}.example.test");
        push_record(&mut msg, &Owner::Pointer, 5, 60, &cname(&target));
    }
    msg
}

fn reachable_chain(links: usize) -> Vec<u8> {
    let mut msg = response("n0.test", 1, (links + 1) as u16);
    for index in 0..links {
        let owner = format!("n{index}.test");
        let target = format!("n{}.test", index + 1);
        push_record(&mut msg, &Owner::Name(&owner), 5, 60, &cname(&target));
    }
    let last = format!("n{links}.test");
    push_record(&mut msg, &Owner::Name(&last), 1, 60, &[192, 0, 2, 1]);
    msg
}

fn reachable_fanout(count: usize) -> Vec<u8> {
    let mut msg = response("n0.test", 1, count as u16);
    for index in 0..count {
        let target = format!("t{index}.test");
        push_record(&mut msg, &Owner::Name("n0.test"), 5, 60, &cname(&target));
    }
    msg
}

fn reachable_unrelated() -> Vec<u8> {
    let mut msg = response("n0.test", 1, 8);
    for index in 0..8usize {
        let owner = format!("other{index}.test");
        let target = format!("target{index}.test");
        push_record(&mut msg, &Owner::Name(&owner), 5, 60, &cname(&target));
    }
    msg
}

fn reachable_uppercase() -> Vec<u8> {
    let mut msg = response("N0.TEST", 1, 8);
    for index in 0..7usize {
        let owner = format!("N{index}.TEST");
        let target = format!("N{}.TEST", index + 1);
        push_record(&mut msg, &Owner::Name(&owner), 5, 60, &cname(&target));
    }
    push_record(&mut msg, &Owner::Name("N7.TEST"), 1, 60, &[192, 0, 2, 1]);
    msg
}

fn v4_records(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| vec![192, 0, 2, index as u8])
        .collect()
}

fn v6_records(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            let mut address = [0x20u8; 16];
            address[15] = index as u8;
            address.to_vec()
        })
        .collect()
}

fn mapped_records(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| {
            if index % 2 == 0 {
                vec![192, 0, 2, index as u8]
            } else {
                std::net::Ipv4Addr::new(198, 51, 100, index as u8)
                    .to_ipv6_mapped()
                    .octets()
                    .to_vec()
            }
        })
        .collect()
}

fn parse_answer_case(message: &[u8], iters: u64) -> Bench {
    stateless(
        iters,
        || dns::parse_answer(black_box(message)),
        |answer| answer_checksum(answer.as_ref()),
    )
}

fn reachable_case(message: &[u8], queried: &[u8], iters: u64) -> Bench {
    stateless(
        iters,
        || dns::reachable_owners(black_box(message), black_box(queried)),
        |names| names_checksum(names.as_ref()),
    )
}

fn ip_answer_case(question: &Question, records: &[Vec<u8>], iters: u64) -> Bench {
    stateless(
        iters,
        || dns::ip_answer(black_box(question), 0, 60, black_box(records)),
        |bytes| option_bytes_checksum(bytes.as_deref()),
    )
}

fn build_query_case(name: &[u8], qtype: u16, edns: Option<Edns>, iters: u64) -> Bench {
    stateless(
        iters,
        || {
            dns::build_query(
                black_box(0x1234),
                black_box(name),
                black_box(qtype),
                black_box(edns),
            )
        },
        |bytes| option_bytes_checksum(bytes.as_deref()),
    )
}

fn main() {
    let mut args = std::env::args().skip(1);
    let scenario = args.next().unwrap_or_else(|| {
        eprintln!("usage: dns-proof <scenario>");
        std::process::exit(2);
    });
    if args.next().is_some() {
        eprintln!("usage: dns-proof <scenario>");
        std::process::exit(2);
    }
    let (name, iters, bench) = match scenario.as_str() {
        "parse_answer_a_batch8" => (
            "parse_answer_a_batch8",
            100_000,
            parse_answer_case(&a_batch(8), 100_000),
        ),
        "parse_answer_a_batch32" => (
            "parse_answer_a_batch32",
            50_000,
            parse_answer_case(&a_batch(32), 50_000),
        ),
        "parse_answer_a_batch64" => (
            "parse_answer_a_batch64",
            30_000,
            parse_answer_case(&a_batch(64), 30_000),
        ),
        "parse_answer_aaaa_batch16" => (
            "parse_answer_aaaa_batch16",
            50_000,
            parse_answer_case(&aaaa_batch(16), 50_000),
        ),
        "parse_answer_mixed_batch12" => (
            "parse_answer_mixed_batch12",
            50_000,
            parse_answer_case(&mixed_batch(), 50_000),
        ),
        "parse_answer_long_owner_batch8" => (
            "parse_answer_long_owner_batch8",
            50_000,
            parse_answer_case(&long_owner_batch(), 50_000),
        ),
        "parse_answer_uppercase_batch8" => (
            "parse_answer_uppercase_batch8",
            50_000,
            parse_answer_case(&uppercase_batch(), 50_000),
        ),
        "parse_answer_root_owner" => (
            "parse_answer_root_owner",
            200_000,
            parse_answer_case(&root_answer(), 200_000),
        ),
        "parse_answer_txt_batch12" => (
            "parse_answer_txt_batch12",
            50_000,
            parse_answer_case(&txt_batch(), 50_000),
        ),
        "parse_answer_cname_batch8" => (
            "parse_answer_cname_batch8",
            50_000,
            parse_answer_case(&cname_batch(), 50_000),
        ),
        "reachable_cname_chain4" => (
            "reachable_cname_chain4",
            50_000,
            reachable_case(&reachable_chain(4), b"n0.test", 50_000),
        ),
        "reachable_cname_chain8" => (
            "reachable_cname_chain8",
            50_000,
            reachable_case(&reachable_chain(8), b"n0.test", 50_000),
        ),
        "reachable_cname_chain16" => (
            "reachable_cname_chain16",
            30_000,
            reachable_case(&reachable_chain(16), b"n0.test", 30_000),
        ),
        "reachable_cname_chain32" => (
            "reachable_cname_chain32",
            20_000,
            reachable_case(&reachable_chain(32), b"n0.test", 20_000),
        ),
        "reachable_fanout8" => (
            "reachable_fanout8",
            50_000,
            reachable_case(&reachable_fanout(8), b"n0.test", 50_000),
        ),
        "reachable_fanout32" => (
            "reachable_fanout32",
            20_000,
            reachable_case(&reachable_fanout(32), b"n0.test", 20_000),
        ),
        "reachable_unrelated8" => (
            "reachable_unrelated8",
            50_000,
            reachable_case(&reachable_unrelated(), b"n0.test", 50_000),
        ),
        "reachable_uppercase_chain8" => (
            "reachable_uppercase_chain8",
            50_000,
            reachable_case(&reachable_uppercase(), b"N0.TEST", 50_000),
        ),
        "ip_answer_a_batch8" => (
            "ip_answer_a_batch8",
            100_000,
            ip_answer_case(&question("example.com.", 1), &v4_records(8), 100_000),
        ),
        "ip_answer_a_batch32" => (
            "ip_answer_a_batch32",
            50_000,
            ip_answer_case(&question("example.com.", 1), &v4_records(32), 50_000),
        ),
        "ip_answer_a_batch64" => (
            "ip_answer_a_batch64",
            30_000,
            ip_answer_case(&question("example.com.", 1), &v4_records(64), 30_000),
        ),
        "ip_answer_aaaa_batch16" => (
            "ip_answer_aaaa_batch16",
            50_000,
            ip_answer_case(&question("example.com.", 28), &v6_records(16), 50_000),
        ),
        "ip_answer_a_root_batch8" => (
            "ip_answer_a_root_batch8",
            100_000,
            ip_answer_case(&question(".", 1), &v4_records(8), 100_000),
        ),
        "ip_answer_a_mapped_batch16" => (
            "ip_answer_a_mapped_batch16",
            50_000,
            ip_answer_case(&question("example.com.", 1), &mapped_records(16), 50_000),
        ),
        "build_query_plain_root" => (
            "build_query_plain_root",
            200_000,
            build_query_case(b".", 1, None, 200_000),
        ),
        "build_query_edns_v4" => (
            "build_query_edns_v4",
            100_000,
            build_query_case(
                b"example.com.",
                1,
                Some(Edns {
                    client_ip: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1))),
                    padding: 0,
                }),
                100_000,
            ),
        ),
        "build_query_edns_v6_padding" => (
            "build_query_edns_v6_padding",
            100_000,
            build_query_case(
                b"example.com.",
                28,
                Some(Edns {
                    client_ip: Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
                    padding: 13,
                }),
                100_000,
            ),
        ),
        other => {
            eprintln!("unknown scenario: {other}");
            std::process::exit(2);
        }
    };
    report(name, iters, &bench);
}
