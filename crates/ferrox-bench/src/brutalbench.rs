use std::fmt::Write as _;
use std::hint::black_box;
use std::time::{Duration, Instant};

use ferrox_core::shadowquic::{BrutalConfigCore, BrutalCore};

const ITERATIONS: usize = 200_000;
const ROUNDS: usize = 9;

fn time_new() -> f64 {
    let start = Instant::now();
    let base = start;
    let mut controller = BrutalCore::new(
        BrutalConfigCore::new(100_000_000, 16 * 1024, 1.25, 0.8, 50, true),
        base,
        1200,
    );
    let mut now = base;
    let mut sink = 0u64;
    for index in 0..ITERATIONS {
        controller.on_sent(1200);
        now += Duration::from_micros(100);
        controller.on_ack_bytes(1200, Duration::from_millis(20));
        if index % 16 == 0 {
            controller.on_loss_bytes(1200);
        }
        controller.on_end_acks(now);
        sink = sink.wrapping_add(controller.window_cached());
    }
    black_box(sink);
    start.elapsed().as_nanos() as f64 / ITERATIONS as f64
}

fn time_old() -> f64 {
    let start = Instant::now();
    let base = start;
    let mut controller = brutal_core::BrutalCore::new(
        brutal_core::BrutalConfigCore::new(100_000_000, 16 * 1024, 1.25, 0.8, 50, true),
        base,
        1200,
    );
    let mut now = base;
    let mut sink = 0u64;
    for index in 0..ITERATIONS {
        controller.on_sent(1200);
        now += Duration::from_micros(100);
        controller.on_ack_bytes(1200, Duration::from_millis(20));
        if index % 16 == 0 {
            controller.on_loss_bytes(1200);
        }
        controller.on_end_acks(now);
        sink = sink.wrapping_add(controller.window_cached());
    }
    black_box(sink);
    start.elapsed().as_nanos() as f64 / ITERATIONS as f64
}

pub(crate) fn report() -> String {
    let mut new_best = f64::MAX;
    let mut old_best = f64::MAX;
    for round in 0..ROUNDS {
        if round % 2 == 0 {
            new_best = new_best.min(time_new());
            old_best = old_best.min(time_old());
        } else {
            old_best = old_best.min(time_old());
            new_best = new_best.min(time_new());
        }
    }
    let mut out = String::new();
    let _ = writeln!(out, "\n## ShadowQUIC brutal controller\n");
    let _ = writeln!(out, "| implementation | ns/iteration |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(out, "| owned core | {new_best:.1} |");
    let _ = writeln!(out, "| brutal-core crate | {old_best:.1} |");
    let _ = writeln!(
        out,
        "| speedup | {:.2}x |",
        old_best / new_best.max(f64::MIN_POSITIVE)
    );
    out
}
