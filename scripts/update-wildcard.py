#!/usr/bin/env python3
"""Rank the clients outside the default set by their measured throughput against ferrox.

The wildcard is only accurate if it comes from a real run: this reads the
`cell.json` files a matrix run writes and emits `scripts/bench-wildcard.tsv`,
strongest engine first. `run-benchmark-matrix.sh --wildcard N` then appends the
top N that are not already in its engine list and measures them live.

Usage: update-wildcard.py [RESULTS_ROOT] [--out PATH] [--gated NAME]
"""

import argparse
import json
import pathlib
import statistics
import sys

# The clients a normal run does not include. Keeping this list here means a new
# comparator enters the wildcard by being measured, not by editing the runner.
OPTIONAL = (
    "zeronet",
    "xray-rs",
    "rxray",
    "ours",
    "aerion",
    "clash-rs",
    "corduit",
    "shar-core",
    "slipstream-rust",
    "slipstream-anonvector",
)

HEADER = """\
# The wildcard: the fastest measured client that a normal matrix run does not
# include by default. One row per candidate, strongest first. A run appends the
# top N (default 1) that are not already in its engine list and actually
# measures them, so the choice is data, never a hardcoded guess.
#
# engine ratio basis
# `ratio` is the engine's median throughput against ferrox across the priced
# cells of the run named in `basis`. Regenerate after a full run with:
#   python3 scripts/update-wildcard.py <results-root>
"""


def median_throughput(engine):
    """The engine's median throughput over its repeats, or None if it ran nothing."""
    values = [
        run["throughput_mib_s"]
        for run in engine.get("runs") or []
        if isinstance(run.get("throughput_mib_s"), (int, float))
    ]
    if not values:
        return None
    return statistics.median(values)


def priced(cell):
    """A latency or zero-payload cell measures no bytes, so it cannot rank throughput."""
    workload = cell.get("workload") or {}
    if workload.get("traffic") == "tcp-latency":
        return False
    return (workload.get("payload_size") or 0) > 0


def ratios_in(cell, gated):
    """Per-engine throughput ratios against the gated engine for one cell."""
    engines = {engine.get("name"): engine for engine in cell.get("engines") or []}
    own = median_throughput(engines[gated]) if gated in engines else None
    if not own or own <= 0:
        return {}
    out = {}
    for name, engine in engines.items():
        value = median_throughput(engine)
        if value and value > 0:
            out[name] = value / own
    return out


def collect(root, gated):
    """Every priced ratio each optional engine registered, cell by cell."""
    cells = sorted(root.glob("cells/*/cell.json"))
    if not cells:
        cells = sorted(root.glob("**/cells/*/cell.json"))
    samples = {}
    for path in cells:
        try:
            cell = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as error:
            print(f"skip {path}: {error}", file=sys.stderr)
            continue
        if not priced(cell):
            continue
        for name, ratio in ratios_in(cell, gated).items():
            if name in OPTIONAL:
                samples.setdefault(name, []).append(ratio)
    return samples, len(cells)


def main():
    """Rank optional engines and write the wildcard file."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="?", default="target/benchmark-matrix")
    parser.add_argument("--out", default="scripts/bench-wildcard.tsv")
    parser.add_argument("--gated", default="ferrox")
    args = parser.parse_args()

    root = pathlib.Path(args.results)
    if not root.exists():
        parser.error(f"no results tree at {root}")

    samples, cells = collect(root, args.gated)
    if not samples:
        parser.error(f"no optional engine ran against {args.gated} under {root}; nothing to rank")

    ranked = sorted(
        ((statistics.median(values), name, len(values)) for name, values in samples.items()),
        reverse=True,
    )
    lines = [HEADER]
    for ratio, name, count in ranked:
        lines.append(
            f"{name} {ratio:.3f} measured from {count} priced cell(s) in {root} against {args.gated}\n"
        )
    pathlib.Path(args.out).write_text("".join(lines))
    for ratio, name, count in ranked:
        print(f"{name}: {ratio:.3f}x from {count} cell(s)", file=sys.stderr)
    print(f"wrote {args.out} from {cells} cell(s)", file=sys.stderr)


if __name__ == "__main__":
    main()
