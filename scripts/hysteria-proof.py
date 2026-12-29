#!/usr/bin/env python3
"""List or compare the Hysteria proof harness rows against the base build."""

import contextlib
import io
import json
import os
import statistics
import sys
import tempfile

SCENARIOS = (
    "v2_parse_h3_request_browser",
    "v2_parse_h3_request_many_headers",
    "v2_parse_h3_request_post_auth",
    "v2_parse_h3_request_connect",
    "v2_parse_h3_request_long",
    "v2_parse_h3_request_duplicates",
    "v2_parse_h3_request_utf8_headers",
    "v2_parse_h3_request_no_authority",
    "v2_parse_h3_request_no_method",
    "v2_parse_h3_request_status_only",
    "v2_parse_h3_request_invalid_control",
    "v2_parse_h3_request_invalid_method",
    "v2_parse_h3_request_missing_path",
    "v2_parse_origin_continue",
    "v2_parse_origin_early_hints",
    "v2_parse_origin_multiple_info",
    "v2_parse_origin_info_many_headers",
    "v2_parse_origin_info_content_length",
    "v2_parse_origin_continue_head",
    "v2_parse_origin_continue_chunked",
)

PROVEN = set()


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
        if allocation_saving and not (head_allocs < base_allocs or head_bytes < base_bytes):
            reasons.append("no allocation saving")
        base_time = median(base_rows, "time_ns")
        head_time = median(head_rows, "time_ns")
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
        elif allocation_saving:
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
        f"\n{len(PROVEN)}/{len(SCENARIOS)} Hysteria proof rows are gated for an allocation saving; "
        f"all {len(SCENARIOS)} rows match bytes and never allocate more."
    )
    return 0


def row(scenario, **overrides):
    values = {
        "scenario": scenario,
        "checksum": 1,
        "allocs": 4,
        "alloc_bytes": 64,
        "time_ns": 1_000_000,
        "cpu_ticks": 10,
        "ops_per_sec": 1000.0,
        "rss_kib": 2048,
        "hwm_kib": 4096,
    }
    values.update(overrides)
    return values


def selftest():
    base = [row(scenario) for scenario in SCENARIOS]
    with tempfile.TemporaryDirectory() as tmp:
        def run(head_rows):
            base_path = os.path.join(tmp, "base.jsonl")
            head_path = os.path.join(tmp, "head.jsonl")
            for path, rows in ((base_path, base), (head_path, head_rows)):
                with open(path, "w", encoding="utf-8") as handle:
                    for item in rows:
                        handle.write(json.dumps(item) + "\n")
            out, err = io.StringIO(), io.StringIO()
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = compare(base_path, head_path)
            except ValueError as error:
                return -1, str(error)
            return code, err.getvalue()

        checks = []

        def check(label, head_rows, want_code, want_error=None):
            code, err = run(head_rows)
            ok = code == want_code and (want_error is None or want_error in err)
            checks.append((label, ok, err))

        check("identical rows pass as checked", [dict(item) for item in base], 0)

        changed = [dict(item) for item in base]
        changed[-1]["checksum"] += 1
        check("checksum mismatch fails", changed, 1, "checksum differs")

        changed = [dict(item) for item in base]
        changed[-1]["allocs"] = base[-1]["allocs"] + 1
        check("allocation increase fails", changed, 1, "allocs increased")

        changed = [dict(item) for item in base]
        changed[-1]["alloc_bytes"] = base[-1]["alloc_bytes"] + 1
        check("allocation byte increase fails", changed, 1, "alloc bytes increased")

        changed = [dict(item) for item in base]
        changed[-1]["allocs"] = base[-1]["allocs"] - 1
        check("allocation decrease passes", changed, 0)

        changed = [dict(item) for item in base]
        changed[-1]["time_ns"] = base[-1]["time_ns"] * 2
        check("slower row is reported, not speed-gated", changed, 0)

        changed = [dict(item) for item in base]
        changed[-1]["time_ns"] = base[-1]["time_ns"] // 2
        check("faster row is reported, not speed-gated", changed, 0)

        changed = [dict(item) for item in base]
        changed[-1]["allocs"] = base[-1]["allocs"] - 1
        check(
            "nondeterministic allocations fail",
            changed + [dict(item) for item in base[-1:]],
            -1,
            "not deterministic",
        )

        check("missing scenario fails", [dict(item) for item in base[1:]], -1, "scenario set mismatch")

    failed = 0
    for label, ok, err in checks:
        failed += not ok
        print(f"selftest: {'ok  ' if ok else 'FAIL'} {label}")
        if not ok and err:
            print(err, file=sys.stderr)
    return 1 if failed else 0


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
        return selftest()
    if len(sys.argv) == 2 and sys.argv[1] == "list":
        print("\n".join(SCENARIOS))
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "compare":
        return compare(sys.argv[2], sys.argv[3])
    print("usage: hysteria-proof.py --selftest | list | compare <base.jsonl> <head.jsonl>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
