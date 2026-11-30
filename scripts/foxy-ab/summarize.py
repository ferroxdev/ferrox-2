#!/usr/bin/env python3
"""Summarize the ferrox-vs-arman A/B legs into a table and a JSON record.

Durations here are measurements, never gates: this prints the ratio and says
which leg carried the bytes, and it does not fail on who won.
"""

import argparse
import json
import statistics
import sys
from collections import defaultdict


def read_legs(path, keep_drifted=False):
    rates = defaultdict(list)
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) not in (6, 7):
                raise SystemExit(f"{path}:{number}: want 6 or 7 columns, got {line!r}")
            carrier, engine, direction, _round, raw_bytes, raw_seconds = parts[:6]
            same_ip = parts[6] if len(parts) == 7 else "yes"
            try:
                size = int(raw_bytes)
                seconds = float(raw_seconds)
            except ValueError as exc:
                raise SystemExit(f"{path}:{number}: {line!r}: {exc}") from exc
            # Shared mode shares one owner egress, so a drifted leg is still one path; direct mode's differing exit is two.
            if same_ip == "no" and not keep_drifted:
                continue
            if size > 0 and seconds > 0:
                rates[(carrier, engine, direction)].append(size / seconds)
    return rates


def read_resources(path):
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) not in (5, 6, 7, 8, 9):
                raise SystemExit(
                    f"{path}:{number}: want 5 to 9 columns, got {line!r}"
                )
            carrier, engine, raw_cpu, raw_rss, edge = parts[:5]
            same_ip = parts[5] if len(parts) >= 6 else "unknown"
            exit_ip = parts[6] if len(parts) >= 7 else ""
            same_colo = parts[7] if len(parts) >= 8 else "unknown"
            colo = parts[8] if len(parts) >= 9 else ""
            try:
                cpu_ms = int(raw_cpu)
                rss_kib = int(raw_rss)
            except ValueError as exc:
                raise SystemExit(f"{path}:{number}: {line!r}: {exc}") from exc
            key = (carrier, engine)
            previous = rows.get(key)
            if previous is None:
                rows[key] = {
                    "cpu_ms": cpu_ms,
                    "peak_rss_kib": rss_kib,
                    "edge": edge,
                    "same_ip": same_ip,
                    "exit_ip": exit_ip,
                    "same_colo": same_colo,
                    "colo": colo,
                }
                continue
            previous["cpu_ms"] += cpu_ms
            previous["peak_rss_kib"] = max(previous["peak_rss_kib"], rss_kib)
            if same_ip != "yes":
                previous["same_ip"] = "no"
            if same_colo == "no":
                previous["same_colo"] = "no"
            elif same_colo == "yes" and previous["same_colo"] == "unknown":
                previous["same_colo"] = "yes"
            for field, value in (("edge", edge), ("exit_ip", exit_ip), ("colo", colo)):
                seen = previous[field].split(",") if previous[field] else []
                if value and value not in seen:
                    previous[field] = ",".join(seen + [value])
    return rows


def read_probes(path):
    probes = defaultdict(list)
    try:
        handle = open(path, encoding="utf-8")
    except FileNotFoundError:
        return probes
    with handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) != 7:
                raise SystemExit(f"{path}:{number}: want 7 columns, got {line!r}")
            carrier, engine, _probe, raw_ok, raw_connect, raw_ttfb, raw_total = parts
            try:
                ok = int(raw_ok)
                connect = float(raw_connect)
                ttfb = float(raw_ttfb)
                total = float(raw_total)
            except ValueError as exc:
                raise SystemExit(f"{path}:{number}: {line!r}: {exc}") from exc
            probes[(carrier, engine)].append((ok, connect, ttfb, total))
    return probes


def read_sessions(path):
    sessions = defaultdict(list)
    try:
        handle = open(path, encoding="utf-8")
    except FileNotFoundError:
        return sessions
    with handle:
        for number, line in enumerate(handle, 1):
            line = line.strip()
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) != 5:
                raise SystemExit(f"{path}:{number}: want 5 columns, got {line!r}")
            carrier, engine, _sample, ip, colo = parts
            if ip:
                sessions[(carrier, engine)].append((ip, colo))
    return sessions


def percentile(values, q):
    if not values:
        return None
    ordered = sorted(values)
    return ordered[int(round((len(ordered) - 1) * q))]


def successive_jitter(values):
    """RFC 3550-style jitter: the mean absolute difference of successive samples.

    A standard deviation folds the absolute delay into the spread, so a steady
    but slow path reads as jittery. Successive differences measure the
    variation a caller actually feels between one probe and the next.
    """
    if not values:
        return None
    if len(values) < 2:
        return 0.0
    return statistics.mean(abs(b - a) for a, b in zip(values, values[1:]))


def moved_bytes(path):
    total = defaultdict(int)
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            parts = line.strip().split("\t")
            if len(parts) not in (6, 7):
                continue
            carrier, engine, _direction, _round, raw_bytes, _seconds = parts[:6]
            try:
                total[(carrier, engine)] += int(raw_bytes)
            except ValueError:
                continue
    return total


def mib(rate):
    return rate / (1 << 20)


def ratio(numerator, denominator):
    if denominator == 0:
        return None
    return numerator / denominator


def fmt(value, digits=2):
    return "n/a" if value is None else f"{value:.{digits}f}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--legs", default="target/foxy-ab/legs.tsv")
    parser.add_argument("--resources", default="target/foxy-ab/resources.tsv")
    parser.add_argument("--probes", default="target/foxy-ab/probes.tsv")
    parser.add_argument("--sessions", default="target/foxy-ab/sessions.tsv")
    parser.add_argument("--mode", default="direct")
    parser.add_argument("--owner", default="arman")
    parser.add_argument("--json", default="target/foxy-ab/summary.json")
    args = parser.parse_args()

    rates = read_legs(args.legs, keep_drifted=args.mode == "shared")
    resources = read_resources(args.resources)
    probes = read_probes(args.probes)
    sessions = read_sessions(args.sessions)
    totals = moved_bytes(args.legs)

    carriers = sorted(
        {key[0] for key in rates}
        | {key[0] for key in resources}
        | {key[0] for key in probes}
        | {key[0] for key in sessions}
    )
    directions = ["download", "upload"]
    summary = {
        "mode": args.mode,
        "owner": args.owner,
        "carriers": {},
        "note": "durations are measurements, not gates",
    }

    lines = []
    lines.append("### Foxy lane A/B, ferrox vs arman (same pass, same edge and edge IP)")
    lines.append("")
    lines.append("| carrier | direction | ferrox MiB/s | arman MiB/s | ferrox / arman | rounds |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for carrier in carriers:
        cell = {}
        for direction in directions:
            ferrox = rates.get((carrier, "ferrox", direction), [])
            arman = rates.get((carrier, "arman", direction), [])
            f_med = statistics.median(ferrox) if ferrox else None
            a_med = statistics.median(arman) if arman else None
            cell[direction] = {
                "ferrox_mib_s": None if f_med is None else mib(f_med),
                "arman_mib_s": None if a_med is None else mib(a_med),
                "ferrox_over_arman": None
                if f_med is None or a_med is None
                else ratio(f_med, a_med),
                "rounds": [len(ferrox), len(arman)],
            }
            lines.append(
                f"| {carrier} | {direction} | "
                f"{fmt(None if f_med is None else mib(f_med))} | "
                f"{fmt(None if a_med is None else mib(a_med))} | "
                f"{fmt(cell[direction]['ferrox_over_arman'], 3)} | "
                f"{len(ferrox)}/{len(arman)} |"
            )
        summary["carriers"][carrier] = cell

    lines.append("")
    lines.append(
        "| carrier | engine | CPU ms | CPU ms/MiB | peak RSS KiB | same IP | same colo | exit IP | edge |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for carrier in carriers:
        for engine in ("ferrox", "arman"):
            row = resources.get((carrier, engine))
            if row is None:
                continue
            total = totals.get((carrier, engine), 0)
            per_mib = None if total == 0 else row["cpu_ms"] / (total / (1 << 20))
            summary["carriers"].setdefault(carrier, {}).setdefault("resources", {})[
                engine
            ] = {
                "cpu_ms": row["cpu_ms"],
                "cpu_ms_per_mib": per_mib,
                "peak_rss_kib": row["peak_rss_kib"],
                "same_ip": row["same_ip"],
                "same_colo": row["same_colo"],
                "exit_ip": row["exit_ip"],
                "colo": row["colo"],
                "edge": row["edge"],
            }
            exit_ip = f"`{row['exit_ip']}`" if row["exit_ip"] else ""
            lines.append(
                f"| {carrier} | {engine} | {row['cpu_ms']} | {fmt(per_mib, 3)} | "
                f"{row['peak_rss_kib']} | {row['same_ip']} | {row['same_colo']} | "
                f"{exit_ip} | `{row['edge']}` |"
            )

    if any(
        row["same_ip"] == "no"
        for row in resources.values()
    ):
        lines.append("")
        lines.append(
            "`same IP = no` means both engines dialed the same edge and edge IP, "
            "but the provider gave each session its own egress address: the server "
            "is the same, the exit IP is per session."
        )

    if any(row["same_colo"] == "no" for row in resources.values()):
        lines.append("")
        lines.append(
            "`same colo = no` means the two engines exited through different "
            "Cloudflare metros even though they dialed the same edge IP."
        )

    if args.mode == "shared":
        lines.append("")
        lines.append(
            f"Shared mode: one {args.owner} session carries both relays, so the cell "
            "compares the local relay and holds the Foxy transport constant. A leg whose "
            "exit drifted mid-run is kept here: both relays ride the same owner, so they "
            "saw the same drift, and dropping it would leave a median of one session."
        )

    if sessions:
        lines.append("")
        lines.append(
            "| carrier | engine | tunnels | distinct exit IPs | distinct colos | colos |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for carrier in carriers:
            for engine in ("ferrox", "arman"):
                rows = sessions.get((carrier, engine))
                if not rows:
                    continue
                ips = sorted({ip for ip, _ in rows})
                colos = sorted({colo for _, colo in rows if colo})
                summary["carriers"].setdefault(carrier, {}).setdefault(
                    "session_spread", {}
                )[engine] = {
                    "tunnels": len(rows),
                    "distinct_exit_ips": len(ips),
                    "distinct_colos": len(colos),
                    "exit_ips": ips,
                    "colos": colos,
                }
                lines.append(
                    f"| {carrier} | {engine} | {len(rows)} | {len(ips)} | "
                    f"{len(colos)} | {', '.join(colos) if colos else 'n/a'} |"
                )
        lines.append("")
        lines.append(
            "One engine session, several tunnels: `distinct exit IPs = 1` means "
            "the provider pins egress per session, so a differing pair is a "
            "different session rather than a different path."
        )

    if probes:
        lines.append("")
        lines.append(
            "| carrier | engine | probes | loss % | median TTFB ms | p95 TTFB ms | "
            "jitter ms (successive) | stdev ms |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for carrier in carriers:
            for engine in ("ferrox", "arman"):
                rows = probes.get((carrier, engine))
                if not rows:
                    continue
                n = len(rows)
                lost = sum(1 for ok, *_ in rows if ok == 0)
                ttfb = [t for ok, _c, t, _total in rows if ok and t > 0]
                median = statistics.median(ttfb) if ttfb else None
                p95 = percentile(ttfb, 0.95)
                jitter = successive_jitter(ttfb)
                if len(ttfb) > 1:
                    stdev = statistics.pstdev(ttfb)
                elif ttfb:
                    stdev = 0.0
                else:
                    stdev = None
                loss_pct = 100.0 * lost / n
                summary["carriers"].setdefault(carrier, {}).setdefault("probes", {})[
                    engine
                ] = {
                    "probes": n,
                    "loss_pct": loss_pct,
                    "median_ttfb_ms": None if median is None else median * 1000,
                    "p95_ttfb_ms": None if p95 is None else p95 * 1000,
                    "jitter_ms": None if jitter is None else jitter * 1000,
                    "stdev_ms": None if stdev is None else stdev * 1000,
                }
                lines.append(
                    f"| {carrier} | {engine} | {n} | {fmt(loss_pct, 1)} | "
                    f"{fmt(None if median is None else median * 1000, 1)} | "
                    f"{fmt(None if p95 is None else p95 * 1000, 1)} | "
                    f"{fmt(None if jitter is None else jitter * 1000, 1)} | "
                    f"{fmt(None if stdev is None else stdev * 1000, 1)} |"
                )
        for carrier in carriers:
            cell = summary["carriers"][carrier]
            res = cell.get("probes", {})
            f = res.get("ferrox")
            a = res.get("arman")
            if f and a:
                f_med = f.get("median_ttfb_ms")
                a_med = a.get("median_ttfb_ms")
                if f_med and a_med:
                    cell["ferrox_ttfb_over_arman"] = ratio(f_med, a_med)
                f_jit = f.get("jitter_ms")
                a_jit = a.get("jitter_ms")
                if f_jit is not None and a_jit:
                    cell["ferrox_jitter_over_arman"] = ratio(f_jit, a_jit)
                cell["ferrox_loss_pp_minus_arman"] = f["loss_pct"] - a["loss_pct"]
        lines.append("")
        lines.append(
            "TTFB is the time from the probe to the first response byte through the "
            "tunnel; loss is a probe that timed out or reset at this layer, not a "
            "kernel packet counter. Jitter is the mean absolute difference of "
            "successive TTFB samples (RFC 3550 style); stdev is the spread around "
            "the mean. Lower TTFB, lower loss and lower jitter are better."
        )

    for carrier in carriers:
        cell = summary["carriers"][carrier]
        res = cell.get("resources", {})
        ferrox = res.get("ferrox")
        arman = res.get("arman")
        if ferrox and arman:
            f_per_mib = ferrox.get("cpu_ms_per_mib")
            a_per_mib = arman.get("cpu_ms_per_mib")
            if f_per_mib and a_per_mib:
                cell["arman_cpu_per_mib_over_ferrox"] = ratio(a_per_mib, f_per_mib)
            cell["ferrox_rss_over_arman"] = ratio(
                ferrox["peak_rss_kib"], arman["peak_rss_kib"]
            )

    lines.append("")
    lines.append(
        "A throughput ratio above 1.0 is ferrox faster on that cell; a CPU-per-MiB "
        "ratio above 1.0 is ferrox cheaper per byte; an RSS ratio below 1.0 is "
        "ferrox smaller. Nothing here gates a build: the byte counts gate, the "
        "durations are read."
    )

    text = "\n".join(lines) + "\n"
    with open(args.json, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
