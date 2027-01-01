#!/usr/bin/env python3
"""List or compare the Foxy proof harness rows against the base build."""

import contextlib
import io
import json
import os
import statistics
import sys
import tempfile

SCENARIOS = (
    "hawk_normalised",
    "signed_header",
    "login_body",
    "token_body",
    "escape_json_ascii",
    "escape_json_control",
    "escape_json_unicode",
    "escape_json_long",
    "escape_json_sparse",
    "escape_json_into_ascii",
    "escape_json_into_control",
    "escape_json_into_unicode",
    "escape_json_into_long",
    "escape_json_into_sparse",
    "escape_json_control_long",
    "escape_json_unicode_long",
    "escape_json_sparse_long",
    "escape_json_into_control_long",
    "escape_json_into_unicode_long",
    "escape_json_into_sparse_long",
    "escape_json_unicode_short",
    "escape_json_into_unicode_short",
    "escape_json_sparse_short",
    "hkdf_expand_32",
    "hkdf_expand_64",
    "hkdf_expand_96",
    "hkdf_expand_42",
    "hkdf_expand_256",
    "hkdf_expand_long_info",
    "hawk_credentials_300",
    "auth_pw_long_email",
    "hex_to_bytes_invalid",
    "pins_parse_eight",
    "pins_parse_checked_eight",
    "hawk_credentials_64",
    "hawk_credentials_128",
    "hawk_credentials_256",
    "allowance_line_limit",
    "allowance_line_reset",
    "allowance_line_limit_reset",
    "health_timeout_repeat",
    "health_timeout_ten",
    "refusals_remember_many",
    "edge_strikes_note_many",
    "catalog_country",
    "catalog_country_wide",
    "catalog_country_huge",
    "catalog_tier",
    "catalog_tier_wide",
    "catalog_tier_huge",
    "link_percent_decode",
    "spki_pin",
    "link_parse_plain",
    "link_parse_long",
    "link_parse_unicode",
    "link_parse_many_params",
    "link_parse_authority_escapes",
    "link_parse_fragment_escapes",
    "link_parse_long_escapes",
    "link_parse_long_escapes_overflow",
    "link_parse_long_escapes_large",
    "code_body",
    "body_escape",
    "body_unicode",
    "token_body_short",
    "login_body_escape",
    "link_parse_authority_only",
    "link_parse_name_only",
    "link_parse_authority_and_name",
    "link_parse_plain_params",
    "login_body_short",
    "login_body_no_method",
    "login_body_long",
    "login_body_unicode",
    "token_body_long",
    "hawk_normalised_ascii",
    "hawk_normalised_unicode",
    "signed_header_short",
    "signed_header_long",
    "jwt_expiry",
    "connect_ip_h2",
    "connect_ip_qpack",
    "connect_ip_qpack_named",
    "connect_ip_qpack_named_protocol",
    "ip_path_v6",
    "address_request_single",
    "address_requests_batch",
    "address_assign_encode",
    "route_advert_encode",
    "packet_encode",
    "packet_encode_bare",
    "udp_datagram_v4",
    "udp_datagram_v6",
    "icmp_too_large_v4",
    "icmp_too_large_v6",
    "udp_path_v6",
    "connect_udp_h2",
    "connect_udp_h1",
    "connect_udp_qpack",
    "datagram_encode",
    "huffman_encode",
    "huffman_decode",
    "qpack_field",
    "hpack_connect",
    "qpack_connect",
    "qpack_fields_many",
    "address_assign_many",
    "route_advert_many",
    "datagram_prefix_wide",
    "authority_port_443",
    "quic_varint_single",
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
        f"\n{len(PROVEN)}/{len(SCENARIOS)} Foxy proof rows are gated for an allocation saving; "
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

        check("identical rows pass", [dict(item) for item in base], 0)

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
    print("usage: foxy-proof.py --selftest | list | compare <base.jsonl> <head.jsonl>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
