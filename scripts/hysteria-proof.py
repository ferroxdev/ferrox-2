#!/usr/bin/env python3
"""List or compare the Hysteria proof harness rows against the base build."""

import json
import statistics
import sys

SCENARIOS = (
    "v2_tcp_request",
    "v2_tcp_request_body",
    "v2_tcp_response",
    "v2_udp_checked",
    "v2_udp_unchecked",
    "v2_h3_response_bodyless",
    "v2_h3_response_body",
    "v2_tcp_request_pad",
    "v2_tcp_request_body_large",
    "v2_tcp_response_large",
    "v2_udp_unchecked_large",
    "v2_h3_response_headers",
    "v1_client_hello",
    "v1_server_hello",
    "v1_client_request",
    "v1_server_response",
    "v1_udp_checked",
    "v1_udp_unchecked",
    "v1_client_request_large",
    "v1_server_response_large",
    "v1_udp_unchecked_large",
    "v2_verify_auth_request",
    "v2_verify_auth_request_padding",
    "v2_verify_auth_request_long",
    "v2_verify_auth_request_any",
    "v2_verify_auth_request_any_single",
    "v2_verify_auth_request_any_many",
    "v2_is_hysteria_auth_shape",
    "v2_is_hysteria_auth_shape_padding",
    "v2_is_hysteria_auth_shape_long",
    "v2_read_auth_response",
    "v2_read_auth_response_tcp",
    "v2_read_auth_response_full_udp",
    "v2_read_auth_response_full_tcp",
    "v2_verify_auth_response",
    "v2_verify_auth_response_padding",
)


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
        if not (head_allocs < base_allocs or head_bytes < base_bytes):
            reasons.append("no allocation saving")
        base_time = median(base_rows, "time_ns")
        head_time = median(head_rows, "time_ns")
        if head_time >= base_time:
            reasons.append("time not faster")
        base_cpu = median(base_rows, "cpu_ticks")
        head_cpu = median(head_rows, "cpu_ticks")
        base_ops = median(base_rows, "ops_per_sec")
        head_ops = median(head_rows, "ops_per_sec")
        base_rss = median(base_rows, "rss_kib")
        head_rss = median(head_rows, "rss_kib")
        base_hwm = median(base_rows, "hwm_kib")
        head_hwm = median(head_rows, "hwm_kib")
        speedup = base_time / head_time if head_time else 0.0
        verdict = "proven" if not reasons else "; ".join(reasons)
        if reasons:
            failures.append(f"{scenario}: {verdict}")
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
    print(f"\n{len(SCENARIOS)}/{len(SCENARIOS)} Hysteria proof rows are bit-identical and faster.")
    return 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "list":
        print("\n".join(SCENARIOS))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        return compare(sys.argv[2], sys.argv[3])
    print("usage: hysteria-proof.py list | compare <base.jsonl> <head.jsonl>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
