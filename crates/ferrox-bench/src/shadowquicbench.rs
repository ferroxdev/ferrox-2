use std::collections::HashMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::time::Instant;

use ferrox_core::shadowquic::{self as wire, Address, SocksAddr};

const PACKETS: usize = 65_536;
const ROUNDS: usize = 9;
const ID: u16 = 0x1234;

fn sample() -> SocksAddr {
    SocksAddr {
        address: Address::Domain(b"example.com".to_vec()),
        port: 443,
    }
}

fn direct(destination: &SocksAddr, out: &mut Vec<u8>) -> usize {
    out.clear();
    wire::encode_udp_control(destination, ID, out).expect("the frame fits");
    out.len()
}

fn staged(destination: &SocksAddr) -> Vec<u8> {
    let mut out = Vec::new();
    wire::encode_udp_control(destination, ID, &mut out).expect("the frame fits");
    out
}

fn time_direct(destination: &SocksAddr, out: &mut Vec<u8>) -> f64 {
    let start = Instant::now();
    for _ in 0..PACKETS {
        let len = direct(black_box(destination), out);
        let _ = black_box(&out[..len]);
    }
    start.elapsed().as_nanos() as f64 / PACKETS as f64
}

fn time_staged(destination: &SocksAddr) -> f64 {
    let start = Instant::now();
    for _ in 0..PACKETS {
        let out = black_box(staged(black_box(destination)));
        let _ = black_box(out.len());
    }
    start.elapsed().as_nanos() as f64 / PACKETS as f64
}

pub(crate) fn report() -> String {
    let destination = sample();
    let mut buffer = Vec::with_capacity(64);
    let direct_len = direct(&destination, &mut buffer);
    let staged_frame = staged(&destination);
    assert_eq!(
        &buffer[..direct_len],
        staged_frame.as_slice(),
        "both paths write one control frame"
    );
    let mut direct_best = f64::MAX;
    let mut staged_best = f64::MAX;
    for round in 0..ROUNDS {
        if round % 2 == 0 {
            direct_best = direct_best.min(time_direct(&destination, &mut buffer));
            staged_best = staged_best.min(time_staged(&destination));
        } else {
            staged_best = staged_best.min(time_staged(&destination));
            direct_best = direct_best.min(time_direct(&destination, &mut buffer));
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "\n## ShadowQUIC UDP control frame\n");
    let _ = writeln!(out, "| path | ns/frame |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(out, "| caller buffer, no allocation | {direct_best:.1} |");
    let _ = writeln!(out, "| staging allocation | {staged_best:.1} |");
    let _ = writeln!(
        out,
        "| speedup | {:.2}x |",
        staged_best / direct_best.max(f64::MIN_POSITIVE)
    );
    let entries: Vec<(SocksAddr, u16)> = (0..64)
        .map(|index| {
            (
                SocksAddr {
                    address: Address::Domain(format!("host{index}.example.com").into_bytes()),
                    port: 443,
                },
                u16::try_from(index).expect("fits"),
            )
        })
        .collect();
    let map: HashMap<SocksAddr, u16> = entries.iter().cloned().collect();
    let mut hash_best = f64::MAX;
    let mut scan_best = f64::MAX;
    for round in 0..ROUNDS {
        let lookup = SocksAddr {
            address: Address::Domain(b"host63.example.com".to_vec()),
            port: 443,
        };
        let hash = || {
            let start = Instant::now();
            let mut id = 0;
            for _ in 0..PACKETS {
                id ^= *black_box(&map).get(black_box(&lookup)).expect("present");
            }
            let _ = black_box(id);
            start.elapsed().as_nanos() as f64 / PACKETS as f64
        };
        let scan = || {
            let start = Instant::now();
            let mut id = 0;
            for _ in 0..PACKETS {
                id ^= entries
                    .iter()
                    .find(|(address, _)| address == black_box(&lookup))
                    .map_or(0, |(_, id)| *id);
            }
            let _ = black_box(id);
            start.elapsed().as_nanos() as f64 / PACKETS as f64
        };
        if round % 2 == 0 {
            hash_best = hash_best.min(hash());
            scan_best = scan_best.min(scan());
        } else {
            scan_best = scan_best.min(scan());
            hash_best = hash_best.min(hash());
        }
    }
    let _ = writeln!(out, "\n## ShadowQUIC UDP association lookup (64 peers)\n");
    let _ = writeln!(out, "| path | ns/lookup |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(out, "| address map | {hash_best:.1} |");
    let _ = writeln!(out, "| linear association list | {scan_best:.1} |");
    let _ = writeln!(
        out,
        "| speedup | {:.2}x |",
        scan_best / hash_best.max(f64::MIN_POSITIVE)
    );
    out
}
