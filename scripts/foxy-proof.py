#!/usr/bin/env python3
"""List or compare the Foxy proof harness rows against the base build."""

import json
import statistics
import sys

SCENARIOS = (
    "escape_json_control",
    "escape_json_unicode",
    "escape_json_sparse",
    "escape_json_into_ascii",
    "escape_json_into_control",
    "escape_json_into_unicode",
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
    "allowance_line_limit",
    "allowance_line_reset",
    "allowance_line_limit_reset",
    "health_timeout_repeat",
    "hawk_credentials_64",
    "hawk_credentials_128",
    "hawk_credentials_256",
    "login_body",
    "token_body",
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
    "login_body_short",
    "login_body_no_method",
    "code_body",
    "body_escape",
    "body_unicode",
    "token_body_short",
    "login_body_escape",
    "link_parse_authority_only",
    "link_parse_name_only",
    "link_parse_authority_and_name",
    "link_parse_plain_params",
    "login_body_long",
    "login_body_unicode",
    "token_body_long",
    "hawk_normalised_ascii",
    "hawk_normalised_unicode",
    "link_parse_long_escapes",
    "link_parse_long_escapes_overflow",
    "signed_header_short",
    "signed_header_long",
    "jwt_expiry",
    "connect_udp_h1",
    "huffman_encode",
    "health_timeout_ten",
    "refusals_remember_many",
    "edge_strikes_note_many",
    "hkdf_expand_long_info",
    "hawk_credentials_300",
    "auth_pw_long_email",
    "hex_to_bytes_invalid",
    "pins_parse_eight",
    "pins_parse_checked_eight",
    "qpack_fields_many",
    "link_parse_long_escapes_large",
    "address_assign_many",
    "route_advert_many",
    "datagram_prefix_wide",
    "authority_port_443",
    "quic_varint_single",
)

PROVEN = {
    "escape_json_control",
    "escape_json_unicode",
    "escape_json_sparse",
    "escape_json_control_long",
    "escape_json_unicode_long",
    "escape_json_sparse_long",
    "escape_json_unicode_short",
    "escape_json_sparse_short",
    "connect_udp_h1",
    "huffman_encode",
    "health_timeout_ten",
    "refusals_remember_many",
    "edge_strikes_note_many",
    "hkdf_expand_long_info",
    "hawk_credentials_300",
    "auth_pw_long_email",
    "hex_to_bytes_invalid",
    "pins_parse_eight",
    "pins_parse_checked_eight",
    "qpack_fields_many",
    "link_parse_long_escapes_large",
    "address_assign_many",
    "route_advert_many",
    "datagram_prefix_wide",
    "authority_port_443",
    "quic_varint_single",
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
        f"\n{len(PROVEN)}/{len(SCENARIOS)} Foxy proof rows are gated for an allocation saving; "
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
    print("usage: foxy-proof.py list | compare <base.jsonl> <head.jsonl>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
