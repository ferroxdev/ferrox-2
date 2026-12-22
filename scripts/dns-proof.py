#!/usr/bin/env python3
"""List or compare the DNS proof harness rows against the base build."""

import json
import statistics
import sys

SCENARIOS = (
    "parse_answer_a_batch8",
    "parse_answer_uppercase_batch8",
    "parse_answer_root_owner",
    "parse_answer_txt_batch12",
    "parse_answer_cname_batch8",
    "reachable_cname_chain32",
    "reachable_unrelated8",
    "reachable_unrelated16",
    "reachable_unrelated32",
    "reachable_a_only64",
    "reachable_cname_plus_a64",
    "reachable_cname_self_loop",
    "build_query_edns_v4",
    "build_query_edns_v6_padding",
    "build_query_edns_padding",
    "build_query_edns_v4_padding",
    "build_query_edns_v6",
    "build_query_edns_long_name",
    "build_query_edns_root_name",
    "build_query_edns_v4_padding_64",
    "build_query_edns_v6_padding_64",
    "build_query_edns_padding_128",
    "build_query_edns_long_name_v6",
)

PROVEN = {
    "reachable_a_only64",
    "reachable_unrelated8",
    "reachable_unrelated16",
    "reachable_unrelated32",
    "reachable_cname_self_loop",
}

SPEED_ONLY = set()


def load(path):
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            raw = raw.strip()
            if not raw:
                continue
            row = json.loads(raw)
            rows.setdefault(row["scenario"], []).append(row)
    return rows


def median(rows, key):
    return statistics.median(row[key] for row in rows)


def stable(rows, key):
    values = {row[key] for row in rows}
    if len(values) != 1:
        raise ValueError(f"{key} is not deterministic: {sorted(values)}")
    return values.pop()


def compare(base_path, head_path):
    base = load(base_path)
    head = load(head_path)
    if set(base) != set(SCENARIOS) or set(head) != set(SCENARIOS):
        missing = sorted(set(SCENARIOS) - (set(base) & set(head)))
        extra = sorted((set(base) | set(head)) - set(SCENARIOS))
        raise ValueError(f"scenario set mismatch: missing={missing} extra={extra}")
    failures = []
    lines = [
        "| scenario | same bytes | allocs base -> head | alloc bytes base -> head | time ms base -> head (x) | CPU ticks base -> head | ops/s base -> head | RSS KiB base -> head | HWM KiB base -> head | verdict |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for scenario in SCENARIOS:
        base_rows = base[scenario]
        head_rows = head[scenario]
        reasons = []
        checksums = {row["checksum"] for row in base_rows + head_rows}
        same_bytes = len(checksums) == 1
        if not same_bytes:
            reasons.append("checksum differs")
        try:
            base_allocs = stable(base_rows, "allocs")
            head_allocs = stable(head_rows, "allocs")
            base_bytes = stable(base_rows, "alloc_bytes")
            head_bytes = stable(head_rows, "alloc_bytes")
        except ValueError as error:
            raise ValueError(f"{scenario}: {error}") from error
        if head_allocs > base_allocs:
            reasons.append("allocs increased")
        if head_bytes > base_bytes:
            reasons.append("alloc bytes increased")
        allocation_saving = scenario in PROVEN
        speed_only = scenario in SPEED_ONLY
        if allocation_saving and not (head_allocs < base_allocs or head_bytes < base_bytes):
            reasons.append("no allocation saving")
        base_time = median(base_rows, "time_ns")
        head_time = median(head_rows, "time_ns")
        if speed_only and head_time * 1.02 >= base_time:
            reasons.append("time gain below 1.02x")
        base_cpu = median(base_rows, "cpu_ticks")
        head_cpu = median(head_rows, "cpu_ticks")
        base_ops = median(base_rows, "ops_per_sec")
        head_ops = median(head_rows, "ops_per_sec")
        base_rss = median(base_rows, "rss_kib")
        head_rss = median(head_rows, "rss_kib")
        base_hwm = median(base_rows, "hwm_kib")
        head_hwm = median(head_rows, "hwm_kib")
        speedup = base_time / head_time if head_time else 0.0
        if reasons:
            verdict = "; ".join(reasons)
            failures.append(f"{scenario}: {verdict}")
        elif allocation_saving or speed_only:
            verdict = "proven"
        else:
            verdict = "checked"
        lines.append(
            f"| {scenario} | {same_bytes} | {base_allocs} -> {head_allocs} | "
            f"{base_bytes} -> {head_bytes} | {base_time / 1e6:.3} -> {head_time / 1e6:.3} ({speedup:.3}x) | "
            f"{base_cpu:.0f} -> {head_cpu:.0f} | {base_ops:.0f} -> {head_ops:.0f} | "
            f"{base_rss:.0f} -> {head_rss:.0f} | {base_hwm:.0f} -> {head_hwm:.0f} | {verdict} |"
        )
    print("\n".join(lines))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(
        f"\n{len(PROVEN)}/{len(SCENARIOS)} DNS proof rows are gated for an allocation saving; "
        f"{len(SPEED_ONLY)}/{len(SCENARIOS)} for a speedup; "
        f"all {len(SCENARIOS)} rows match bytes and never allocate more."
    )
    return 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "list":
        print("\n".join(SCENARIOS))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        return compare(sys.argv[2], sys.argv[3])
    print("usage: dns-proof.py list | compare <base.jsonl> <head.jsonl>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
