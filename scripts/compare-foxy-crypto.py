#!/usr/bin/env python3
import argparse
import json
import math
import os
import re
import statistics
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare the shared Rust and Blood foxy proof scenarios."
    )
    parser.add_argument(
        "--rust-bin",
        default="/workspace/.ferrox-target/release/foxy-proof",
        help="path to the Rust foxy-proof binary",
    )
    parser.add_argument(
        "-b",
        "--blood-bin",
        required=True,
        help="path to the Blood foxy binary",
    )
    parser.add_argument(
        "--reps",
        type=int,
        default=3,
        help="alternating repetitions per scenario per implementation",
    )
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    rust_src = (root / "crates/ferrox-bench/src/bin/foxy-proof.rs").read_text()
    blood_src = (root / "blood/foxy/proof.blood").read_text()
    rust_names = set(re.findall(r'^\s*"([a-z0-9_]+)"\s*=>', rust_src, re.M))
    blood_names = re.findall(r'^\s*"([a-z0-9_]+)"\s*=>', blood_src, re.M)
    scenarios = [name for name in blood_names if name in rust_names]
    if not scenarios:
        print("no shared scenarios found", file=sys.stderr)
        return 1

    for binary in (args.rust_bin, args.blood_bin):
        if not os.access(binary, os.X_OK):
            print(f"not executable: {binary}", file=sys.stderr)
            return 1

    print(
        "blood scenarios",
        len(blood_names),
        "shared",
        len(scenarios),
        "rust-only",
        len(rust_names - set(blood_names)),
        "FOXY_TLS_UNAUDITED=" + os.environ.get("FOXY_TLS_UNAUDITED", ""),
        flush=True,
    )
    rows = []
    for name in scenarios:
        results = {"rust": [], "blood": []}
        checks = {"rust": set(), "blood": set()}
        for rep in range(args.reps):
            order = ["rust", "blood"] if rep % 2 == 0 else ["blood", "rust"]
            for who in order:
                cmd = [args.rust_bin, name] if who == "rust" else [args.blood_bin, "proof", name]
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300, env=os.environ.copy()
                )
                if proc.returncode:
                    print("FAIL", who, name, proc.returncode, proc.stdout, proc.stderr)
                    return proc.returncode
                obj = json.loads(proc.stdout.strip().splitlines()[-1])
                checks[who].add(obj["checksum"])
                results[who].append(obj["time_ns"])
        same = checks["rust"] == checks["blood"] and len(checks["rust"]) == 1
        rust_ns = statistics.median(results["rust"])
        blood_ns = statistics.median(results["blood"])
        speedup = rust_ns / blood_ns if blood_ns else 0.0
        rows.append((name, same, rust_ns, blood_ns, speedup, checks))
        print(
            f"{name:32} same={same} rust={rust_ns / 1e6:9.3f}ms "
            f"blood={blood_ns / 1e6:9.3f}ms speedup={speedup:6.3f}x",
            flush=True,
        )

    bad = [row for row in rows if not row[1]]
    print("\nSUMMARY", len(rows), "scenarios, mismatches", len(bad))
    for row in bad:
        print("MISMATCH", row)
    geomean = math.exp(sum(math.log(max(row[4], 1e-9)) for row in rows) / len(rows))
    wins = sum(1 for row in rows if row[4] > 1.05)
    losses = sum(1 for row in rows if row[4] < 0.95)
    print(
        f"geomean Rust/Blood speedup = {geomean:.3f}x; "
        f"blood wins {wins}, rust wins {losses}, ties {len(rows) - wins - losses}"
    )
    for name, _, rust_ns, blood_ns, speedup, _ in sorted(rows, key=lambda row: row[4])[:12]:
        print(
            f"worst {name}: {speedup:.3f}x "
            f"(rust {rust_ns / 1e6:.3f}ms blood {blood_ns / 1e6:.3f}ms)"
        )
    print("--- best ---")
    for name, _, rust_ns, blood_ns, speedup, _ in sorted(rows, key=lambda row: -row[4])[:12]:
        print(
            f"best {name}: {speedup:.3f}x "
            f"(rust {rust_ns / 1e6:.3f}ms blood {blood_ns / 1e6:.3f}ms)"
        )
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
