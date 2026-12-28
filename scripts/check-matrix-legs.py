"""Attribute a slow cell to the leg that lost: client or server.

Every scenario with a reference server runs the admitted clients against it, so
the same corpus already carries the controls a gap needs:

    reference server + reference client      the control
    reference server + best non-ferrox       the client control
    reference server + ferrox copy/splice    the client legs
    ferrox server + reference client         the server leg

The reference is xray-core where it serves the cell, otherwise sing-box. When
either ferrox implementation is below the best non-ferrox client it has the
hole; when the server leg is below the reference under the reference client,
the server does. A ferrox-vs-reference cell that loses while both controls hold
is noise, and this check leaves it to the ratio rows rather than guessing a leg.
A scenario with no reference server at all has no server control and is skipped.
"""

import argparse
import json
import math
import statistics
import subprocess
import sys
import tempfile
from pathlib import Path

REFERENCE = "xray-core"
FALLBACK_REFERENCE = "sing-box"
FERRORX = "ferrox"
FERRORX_VARIANTS = ("ferrox", "ferrox-splice")
VENDORS = ("intel", "amd", "apple")


def load(path):
    try:
        with open(path) as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        print(f"::error::{path}: {exc}", file=sys.stderr)
        return None


def cpu_vendor(cells, override):
    """The measuring host's vendor class, from --cpu-class or the bundle manifest."""
    if override != "any":
        return override
    manifest = Path(cells).parent / "manifest.txt"
    try:
        lines = manifest.read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        if not line.startswith("cpu:"):
            continue
        cpu = line.partition(":")[2].lower()
        for vendor in VENDORS:
            if vendor in cpu:
                return vendor
    return None


def cell_vendor(path, override, fallback):
    """The vendor of the host that ran this cell, from its sidecar when present."""
    if override != "any":
        return override
    try:
        value = (Path(path).parent / "cpu-vendor").read_text().strip().lower()
    except OSError:
        value = ""
    return value if value in VENDORS else fallback


def median_metric(cell, engine, metric):
    """The engine's median over its repeats, or None when it did not run."""
    for entry in cell.get("engines", []):
        if entry.get("name") != engine:
            continue
        samples = [
            run[metric]
            for run in entry.get("runs", [])
            if isinstance(run.get(metric), (int, float))
        ]
        return statistics.median(samples) if samples else None
    return None


def median_throughput(cell, engine):
    return median_metric(cell, engine, "throughput_mib_s")


def best_client(cell):
    """The fastest non-ferrox client in the cell and its median throughput."""
    measured = {}
    for entry in cell.get("engines", []):
        engine = entry.get("name")
        if engine in FERRORX_VARIANTS:
            continue
        value = median_throughput(cell, engine)
        if value is not None:
            measured[engine] = value
    if not measured:
        return None, None
    engine = max(measured, key=lambda name: (measured[name], name))
    return engine, measured[engine]


def median_server_metric(cell, engine, metric):
    """The server's median for the runs this client produced, or None."""
    for entry in cell.get("engines", []):
        if entry.get("name") != engine:
            continue
        samples = [
            run["server"][metric]
            for run in entry.get("runs", [])
            if isinstance(run.get("server"), dict)
            and isinstance(run["server"].get(metric), (int, float))
        ]
        return statistics.median(samples) if samples else None
    return None


def median_ceiling(cell):
    """The harness's own loopback ceiling for the cell, MiB/s, or None."""
    if cell is None:
        return None
    samples = [
        value
        for value in cell.get("harness_ceilings_mib_s", [])
        if isinstance(value, (int, float)) and value > 0
    ]
    return statistics.median(samples) if samples else None


GIB_BYTES = 1024.0 ** 3


def server_cpu_span_millis(cell, engine):
    """The server process's cpu span implied by its per-GiB rate, or None."""
    spans = []
    for entry in cell.get("engines", []):
        if entry.get("name") != engine:
            continue
        for run in entry.get("runs", []):
            server = run.get("server")
            per_gib = server.get("cpu_millis_per_gib") if isinstance(server, dict) else None
            moved = run.get("bytes_moved")
            if (
                isinstance(per_gib, (int, float))
                and isinstance(moved, (int, float))
                and moved > 0
                and per_gib >= 0
            ):
                spans.append(per_gib * moved / GIB_BYTES)
    return statistics.median(spans) if spans else None


def server_cpu_is_priced(cell, client=REFERENCE):
    """A server per-GiB row gates only when one tick is under the tolerance."""
    resolution = cell.get("cpu_resolution_floor_millis", 10)
    if not isinstance(resolution, (int, float)) or resolution <= 0:
        resolution = 10
    span = server_cpu_span_millis(cell, client)
    return span is not None and span * 0.05 >= resolution


def cells_by_scenario(cells_dir, override="any"):
    """(base scenario, server) -> cell document, plus the paths that failed to load."""
    grouped = {}
    errors = []
    fallback = cpu_vendor(cells_dir, override)
    for path in sorted(Path(cells_dir).glob("*/cell.json")):
        cell = load(path)
        if cell is None:
            errors.append(path)
            continue
        scenario = cell.get("scenario", "")
        base, sep, server = scenario.rpartition("--srv-")
        if not sep:
            continue
        cell["_cpu_vendor"] = cell_vendor(path, override, fallback)
        grouped[(base, server)] = cell
    return grouped, errors


def attempted(cell, engine):
    """The engine was asked to run this cell, even if it landed no number."""
    for entry in cell.get("engines", []):
        if entry.get("name") != engine:
            continue
        if entry.get("runs"):
            return True
    return any(f.get("engine") == engine for f in cell.get("failures", []))


def load_baseline(path, strict=False):
    """(base, leg, vendor) -> (ratio, issue, basis) for filed holes.

    A trailing vendor field confines a row to that CPU class; a row without one
    applies to every class, which is what older entries mean.
    """
    known = {}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        if strict:
            raise
        return known
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) not in (4, 5, 6):
            if strict:
                raise ValueError(f"{path}:{number}: expected 4, 5 or 6 fields")
            continue
        base, leg, ratio, issue = parts[:4]
        basis = parts[4] if len(parts) >= 5 else "raw"
        vendor = parts[5] if len(parts) == 6 else None
        if basis not in ("raw", "ceiling"):
            if strict:
                raise ValueError(f"{path}:{number}: basis {basis!r} is not raw or ceiling")
            continue
        if vendor is not None and vendor not in VENDORS:
            if strict:
                raise ValueError(f"{path}:{number}: vendor {vendor!r} is not intel, amd or apple")
            continue
        try:
            value = float(ratio)
        except ValueError:
            if strict:
                raise ValueError(f"{path}:{number}: ratio {ratio!r} is not a number")
            continue
        if not math.isfinite(value):
            if strict:
                raise ValueError(f"{path}:{number}: ratio {ratio!r} is not finite")
            continue
        key = (base, leg, vendor)
        if strict and key in known:
            raise ValueError(
                f"{path}:{number}: duplicate baseline for {base} / {leg} / {vendor or 'any'}"
            )
        known[key] = (value, issue, basis)
    return known


def filed_baseline(baseline, base, leg, vendor):
    """The row that governs this host: the vendor's own, else the classless one."""
    if vendor is not None:
        filed = baseline.get((base, leg, vendor))
        if filed is not None:
            return filed
    return baseline.get((base, leg, None))


def filed_gap_bases(path):
    """The unique scenario bases the baseline files, sorted for a stable replay."""
    try:
        known = load_baseline(path, strict=True)
    except (ValueError, OSError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return None
    return sorted({base for base, _leg, _vendor in known})


def filed_basis_ratio(hole, basis):
    """The current ratio on the basis its baseline was filed on, raw when unavailable."""
    raw = hole.get("raw_ratio", hole["ratio"])
    if basis == "ceiling":
        ceiling = hole.get("ceiling_ratio")
        if ceiling is not None:
            return ceiling
    return raw


def within_baseline(leg, ratio, filed):
    """A hole is known while it is no worse than its filed ratio by more than 0.10.

    Throughput legs are fractions where lower is worse; the server cost legs are
    multiples where higher is worse, so the same subtraction cannot read both.
    """
    if leg in ("server-cpu", "server-threads"):
        return ratio <= filed + 0.10 + 1e-9
    return ratio >= filed - 0.10 - 1e-9


def carries_throughput(cell):
    """Idle, held-open and reconnect cells move no payload, so they have no throughput leg."""
    workload = cell.get("workload") or {}
    return workload.get("traffic") not in ("idle", "held-open", "reconnect")


def select_reference(grouped, base):
    """The reference server cell and its client, xray-core or the sing-box fallback."""
    for name in (REFERENCE, FALLBACK_REFERENCE):
        cell = grouped.get((base, name))
        if cell is not None:
            return name, cell
    return None, None


def check_grouped(grouped, threshold, cpu_threshold, threads_threshold):
    """Every leg gap in the matrix, before baseline reconciliation."""
    holes = []
    checked = 0
    measured = set()
    for base in sorted({key[0] for key in grouped}):
        if "setup" in base:
            continue
        reference_name, reference = select_reference(grouped, base)
        if reference is None:
            continue
        if not carries_throughput(reference):
            continue
        reference_mib_s = median_throughput(reference, reference_name)
        if reference_mib_s is None or reference_mib_s <= 0:
            holes.append({
                "base": base,
                "leg": "reference",
                "ratio": 0.0,
                "unmeasured": True,
                "text": f"{base}: the {reference_name} reference landed no throughput; "
                        f"the control did not run, so the legs cannot be attributed",
            })
            continue
        client_leg = median_throughput(reference, FERRORX)
        server_cell = grouped.get((base, FERRORX))
        server_leg = (
            median_throughput(server_cell, reference_name) if server_cell is not None else None
        )
        # The server leg compares two cells, so a runner that was faster in one
        # of them is not a server loss: each cell's own harness ceiling is the
        # common denominator. The client leg stays raw; both clients share a cell.
        reference_ceiling = median_ceiling(reference)
        server_ceiling = median_ceiling(server_cell)
        raw_ratio = (
            server_leg / reference_mib_s
            if server_leg is not None and reference_mib_s
            else None
        )
        ceiling_ratio = None
        if raw_ratio is not None and reference_ceiling and server_ceiling:
            ceiling_ratio = (server_leg / server_ceiling) / (
                reference_mib_s / reference_ceiling
            )
        server_ratio = ceiling_ratio if ceiling_ratio is not None else raw_ratio
        best_name, best_mib_s = best_client(reference)
        reference_vendor = reference.get("_cpu_vendor")
        server_vendor = (
            server_cell.get("_cpu_vendor") if server_cell is not None else None
        ) or reference_vendor
        checked += 1
        if client_leg is not None:
            measured.add((base, "client", reference_vendor))
        if server_ratio is not None:
            measured.add((base, "server", server_vendor))
        if client_leg is None and attempted(reference, FERRORX):
            holes.append({
                "base": base,
                "leg": "client",
                "ratio": 0.0,
                "unmeasured": True,
                "text": f"{base}: ferrox client landed no number on the {reference_name} server: the client leg lost",
            })
        elif client_leg is not None and client_leg < reference_mib_s * threshold:
            holes.append({
                "base": base,
                "leg": "client",
                "ratio": client_leg / reference_mib_s,
                "text": f"{base}: ferrox client {client_leg:.1f} MiB/s vs "
                        f"{reference_mib_s:.1f} MiB/s ({reference_name} client) on the "
                        f"{reference_name} server, {client_leg / reference_mib_s:.2f}x: "
                        f"the client leg lost",
            })
        for variant in FERRORX_VARIANTS:
            leg = "best" if variant == FERRORX else "best-splice"
            variant_leg = median_throughput(reference, variant)
            if variant_leg is None:
                if attempted(reference, variant):
                    holes.append({
                        "base": base,
                        "leg": leg,
                        "ratio": 0.0,
                        "unmeasured": True,
                        "text": f"{base}: {variant} landed no number on the {reference_name} server: "
                                f"the client leg lost",
                    })
                continue
            if best_mib_s is None:
                continue
            measured.add((base, leg, reference_vendor))
            if variant_leg < best_mib_s * threshold:
                holes.append({
                    "base": base,
                    "leg": leg,
                    "ratio": variant_leg / best_mib_s,
                    "text": f"{base}: {variant} client {variant_leg:.1f} MiB/s vs "
                            f"{best_mib_s:.1f} MiB/s (best client {best_name}) on the "
                            f"{reference_name} server, {variant_leg / best_mib_s:.2f}x",
                })
        if server_leg is None and server_cell is not None and attempted(server_cell, reference_name):
            holes.append({
                "base": base,
                "leg": "server",
                "ratio": 0.0,
                "unmeasured": True,
                "text": f"{base}: {reference_name} client landed no number on the ferrox server: the server leg lost",
            })
        elif server_ratio is not None and server_ratio < threshold:
            basis = " of the harness ceiling" if reference_ceiling and server_ceiling else ""
            holes.append({
                "base": base,
                "leg": "server",
                "ratio": server_ratio,
                "raw_ratio": raw_ratio,
                "ceiling_ratio": ceiling_ratio,
                "text": f"{base}: ferrox server {server_leg:.1f} MiB/s vs "
                        f"{reference_mib_s:.1f} MiB/s ({reference_name} server) with the "
                        f"{reference_name} client, {server_ratio:.2f}x{basis}: the server "
                        f"leg lost",
            })
        if server_cell is not None and attempted(server_cell, reference_name):
            ref_cpu = median_server_metric(reference, reference_name, "cpu_millis_per_gib")
            fer_cpu = median_server_metric(server_cell, reference_name, "cpu_millis_per_gib")
            if (
                ref_cpu is not None
                and fer_cpu is not None
                and server_cpu_is_priced(reference, reference_name)
                and server_cpu_is_priced(server_cell, reference_name)
            ):
                measured.add((base, "server-cpu", server_vendor))
            if (
                median_server_metric(reference, reference_name, "threads_peak") is not None
                and median_server_metric(server_cell, reference_name, "threads_peak") is not None
            ):
                measured.add((base, "server-threads", server_vendor))
            holes.extend(server_cost_holes(
                base,
                reference_name,
                reference,
                server_cell,
                cpu_threshold,
                threads_threshold,
            ))
    for hole in holes:
        base = hole["base"]
        server_cell = grouped.get((base, FERRORX))
        _reference_name, reference = select_reference(grouped, base)
        reference_vendor = reference.get("_cpu_vendor") if reference is not None else None
        if hole["leg"].startswith("server") and server_cell is not None:
            hole["vendor"] = server_cell.get("_cpu_vendor") or reference_vendor
        else:
            hole["vendor"] = reference_vendor
    return holes, checked, measured


def server_cost_holes(base, reference_name, reference, server_cell, cpu_threshold,
                      threads_threshold):
    """The server leg's CPU and thread peak, both lower-is-better.

    The reference client on each server is the control: the same client moves
    the same bytes, so the only difference is the server process. CPU is already
    per GiB, from the same bytes the throughput panel divides by.
    """
    holes = []
    ref_cpu = median_server_metric(reference, reference_name, "cpu_millis_per_gib")
    fer_cpu = median_server_metric(server_cell, reference_name, "cpu_millis_per_gib")
    priced = (
        server_cpu_is_priced(reference, reference_name)
        and server_cpu_is_priced(server_cell, reference_name)
    )
    if ref_cpu is None or fer_cpu is None:
        holes.append({
            "base": base,
            "leg": "server-cpu",
            "ratio": 0.0,
            "unmeasured": True,
            "text": f"{base}: server CPU was not sampled on both legs; "
                    f"the server cost has no measurement, so it cannot be gated",
        })
    elif not priced:
        pass
    elif ref_cpu <= 0:
        holes.append({
            "base": base,
            "leg": "server-cpu",
            "ratio": 0.0,
            "unmeasured": True,
            "text": f"{base}: {reference_name} server CPU is 0 while ferrox reports "
                    f"{fer_cpu:.1f} ms/GiB: no server CPU ratio, so the leg "
                    f"cannot be gated",
        })
    else:
        ratio = fer_cpu / ref_cpu
        if ratio > cpu_threshold:
            holes.append({
                "base": base,
                "leg": "server-cpu",
                "ratio": ratio,
                "text": f"{base}: ferrox server {fer_cpu:.1f} ms/GiB vs "
                        f"{ref_cpu:.1f} ms/GiB ({reference_name} server), {ratio:.2f}x: "
                        f"the server spent more CPU",
            })
    ref_threads = median_server_metric(reference, reference_name, "threads_peak")
    fer_threads = median_server_metric(server_cell, reference_name, "threads_peak")
    if ref_threads is None or fer_threads is None:
        holes.append({
            "base": base,
            "leg": "server-threads",
            "ratio": 0.0,
            "unmeasured": True,
            "text": f"{base}: server threads were not sampled on both legs; "
                    f"the server cost has no measurement, so it cannot be gated",
        })
    elif ref_threads > 0:
        ratio = fer_threads / ref_threads
        if ratio > threads_threshold:
            holes.append({
                "base": base,
                "leg": "server-threads",
                "ratio": ratio,
                "text": f"{base}: ferrox server peaked at {fer_threads:.0f} threads vs "
                        f"{ref_threads:.0f} ({reference_name} server), {ratio:.2f}x: "
                        f"the server held more threads",
            })
    else:
        holes.append({
            "base": base,
            "leg": "server-threads",
            "ratio": 0.0,
            "unmeasured": True,
            "text": f"{base}: {reference_name} server threads are 0 while ferrox reports "
                    f"{fer_threads:.0f}: no ratio, so the leg cannot be gated",
        })
    return holes


def selftest():
    """Prove the server CPU and thread gate fails a losing server and passes a winning one."""
    with tempfile.TemporaryDirectory() as empty:
        proc = run_self(Path(empty))
        if proc.returncode == 0:
            return "an empty cells directory passed the leg gate"
        proc = run_self(Path(empty) / "missing")
        if proc.returncode == 0:
            return "a missing cells directory passed the leg gate"
    with tempfile.TemporaryDirectory() as tmp:
        cells = Path(tmp)
        for server, cpu, threads, throughput in (
            ("xray-core", 100.0, 8.0, 1000.0),
            ("ferrox", 150.0, 12.0, 1000.0),
        ):
            write_fixture(cells, server, cpu, threads, throughput)
        proc = run_self(cells)
        if proc.returncode == 0:
            return "a ferrox server with 1.50x CPU and 1.50x threads passed the gate"
        for expect in ("server spent more CPU", "server held more threads"):
            if expect not in proc.stderr:
                return f"the losing-server gate did not report {expect!r}: {proc.stderr}"

        for server, cpu, threads, throughput in (
            ("xray-core", 100.0, 8.0, 1000.0),
            ("ferrox", 80.0, 6.0, 1000.0),
        ):
            write_fixture(cells, server, cpu, threads, throughput)
        proc = run_self(cells)
        if proc.returncode != 0:
            return f"a cheaper ferrox server failed the gate: {proc.stderr}"

        for server, cpu, threads, throughput in (
            ("xray-core", 100.0, 8.0, 1000.0),
            ("ferrox", None, None, 1000.0),
        ):
            write_fixture(cells, server, cpu, threads, throughput)
        proc = run_self(cells)
        if proc.returncode == 0 or "server CPU was not sampled" not in proc.stderr:
            return f"an unsampled ferrox server passed the gate: {proc.stderr}"

        # A filed row does not bless a leg it cannot measure.
        for server, cpu, threads, throughput in (
            ("xray-core", 100.0, 8.0, 1000.0),
            ("ferrox", None, None, 1000.0),
        ):
            write_fixture(cells, server, cpu, threads, throughput)
        baseline = cells / "leg-gaps.txt"
        baseline.write_text(
            "selftest-vless-raw-down-8|server-cpu|1.30|1\n"
            "selftest-vless-raw-down-8|server-threads|1.30|1\n"
        )
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return f"a filed row blessed an unmeasured server leg: {proc.stderr}"

        # A slower runner in the ferrox-server cell is not a server loss: the
        # ceiling measured in each cell is the common denominator.
        for server, throughput, ceiling in (
            ("xray-core", 1000.0, 2000.0),
            ("ferrox", 800.0, 1000.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, ceiling)
        proc = run_self(cells)
        if proc.returncode != 0:
            return f"a server leg at its cell's ceiling share failed the gate: {proc.stderr}"

        # The same raw ratio at the same ceiling on both cells is a real loss.
        for server, throughput, ceiling in (
            ("xray-core", 1000.0, 1000.0),
            ("ferrox", 800.0, 1000.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, ceiling)
        proc = run_self(cells)
        if proc.returncode == 0:
            return "a server leg below 0.90x at the same ceiling passed the gate"

        # A raw-filed server ratio is compared on its own basis: a raw 0.70 is
        # 0.50 of the ferrox cell's ceiling, and that cell is still the filed gap.
        for server, throughput, ceiling in (
            ("xray-core", 1000.0, 1000.0),
            ("ferrox", 700.0, 1400.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, ceiling)
        baseline = cells / "leg-gaps.txt"
        baseline.write_text("selftest-vless-raw-down-8|server|0.70|1\n")
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a raw baseline was compared against a ceiling ratio: {proc.stderr}"

        # A ceiling-filed entry is compared on the ceiling basis.
        baseline.write_text("selftest-vless-raw-down-8|server|0.50|1|ceiling\n")
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a ceiling baseline was not read: {proc.stderr}"

        # The same ceiling basis still fails a ratio worse than what was filed.
        for server, throughput, ceiling in (
            ("xray-core", 1000.0, 1000.0),
            ("ferrox", 700.0, 1750.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, ceiling)
        baseline.write_text("selftest-vless-raw-down-8|server|0.55|1|ceiling\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a ceiling ratio worse than its filed baseline passed the gate"

        # A baseline leg is fixed only when that leg was measured: a client-only
        # cell cannot retire a server-cpu row.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        write_fixture(cells, "xray-core", 100.0, 8.0, 1000.0)
        baseline.write_text("selftest-vless-raw-down-8|server-cpu|1.30|1\n")
        proc = run_self(cells, baseline)
        if proc.returncode != 0 or "no longer gaps" in proc.stderr:
            return f"an unmeasured server leg was reported fixed: {proc.stderr}"

        # Both ferrox relay implementations are measured against the best client,
        # not only xray-core-rust; the client leg still keeps its reference gate.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server, throughput, comparator in (
            ("xray-core", 1000.0, 1200.0),
            ("ferrox", 1000.0, 1000.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, comparator=comparator)
        baseline.write_text("")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a ferrox client below the best non-ferrox client passed the gate"
        if "best client xray-core-rust" not in proc.stderr:
            return f"the best-client gate lost its comparator: {proc.stderr}"

        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server, throughput, comparator, splice in (
            ("xray-core", 1200.0, 1200.0, 500.0),
            ("ferrox", 1200.0, 1200.0, 500.0),
        ):
            write_fixture(
                cells, server, 100.0, 8.0, throughput,
                comparator=comparator, splice=splice,
            )
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a ferrox-splice client below the best client passed the gate"
        if "ferrox-splice client 500.0 MiB/s" not in proc.stderr:
            return f"the splice best-client gate lost its row: {proc.stderr}"

        # A non-finite filed ratio cannot bless a hole.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server, throughput in (("xray-core", 1000.0), ("ferrox", 800.0)):
            write_fixture(cells, server, 100.0, 8.0, throughput)
        baseline.write_text("selftest-vless-raw-down-8|server|nan|1\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a non-finite baseline ratio blessed a hole"

        # A repeated row must not let a later, more permissive ratio overwrite the first.
        baseline.write_text(
            "selftest-vless-raw-down-8|server|0.70|1\n"
            "selftest-vless-raw-down-8|server|0.50|1\n"
        )
        proc = run_self(cells, baseline)
        if proc.returncode == 0 or "duplicate baseline" not in proc.stderr:
            return f"a duplicate baseline row was accepted: {proc.stderr}"

        # A vendor row governs that class only: the same hole is new on the
        # other class, and a vendor row is preferred to a classless one.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server, throughput, comparator in (
            ("xray-core", 1000.0, 1200.0),
            ("ferrox", 1000.0, 1200.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, comparator=comparator)
        baseline.write_text("selftest-vless-raw-down-8|best|0.80|1|raw|amd\n")
        proc = run_self(cells, baseline, cpu_class="intel")
        if proc.returncode == 0:
            return "an AMD baseline blessed the same hole on Intel"
        proc = run_self(cells, baseline, cpu_class="amd")
        if proc.returncode != 0:
            return f"an AMD baseline did not bless its own class: {proc.stderr}"

        # A protocol the reference client does not carry (ssh) has no xray-core
        # cell at all: the selection is not empty, so attribution is skipped for
        # it rather than failing the render.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        scenario = cells / "selftest-ssh-raw-down-1--srv-sshd" / "cell.json"
        scenario.parent.mkdir(parents=True, exist_ok=True)
        scenario.write_text(json.dumps({
            "scenario": "selftest-ssh-raw-down-1--srv-sshd",
            "engines": [
                {"name": "sing-box", "runs": [{"throughput_mib_s": 500.0}] * 3},
                {"name": "ferrox", "runs": [{"throughput_mib_s": 520.0}] * 3},
            ],
            "failures": [],
        }))
        proc = run_self(cells)
        if proc.returncode != 0:
            return (
                "a selection with no carried xray-core reference failed "
                f"attribution: {proc.stderr}"
            )

        # A scenario with no xray-core server falls back to sing-box as its
        # reference and still gates the ferrox server leg.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        write_fixture(cells, "sing-box", 100.0, 8.0, 1000.0, client="sing-box")
        write_fixture(cells, "ferrox", 100.0, 8.0, 800.0, client="sing-box")
        proc = run_self(cells)
        if proc.returncode == 0:
            return "a slow ferrox server passed against the sing-box fallback"
        if "sing-box server" not in proc.stderr:
            return f"the sing-box fallback gate lost its server row: {proc.stderr}"

        # A reconnect row moves no payload: it has a zero throughput control and
        # must not fail leg attribution for lacking a throughput ratio.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server in ("xray-core", "ferrox"):
            scenario = cells / f"selftest-vless-raw-reconnect-16--srv-{server}" / "cell.json"
            scenario.parent.mkdir(parents=True, exist_ok=True)
            scenario.write_text(json.dumps({
                "scenario": f"selftest-vless-raw-reconnect-16--srv-{server}",
                "workload": {"traffic": "reconnect"},
                "engines": [
                    {"name": "xray-core", "runs": [{"throughput_mib_s": 0}] * 3},
                    {"name": "ferrox", "runs": [{"throughput_mib_s": 0}] * 3},
                ],
                "failures": [],
            }))
        proc = run_self(cells)
        if proc.returncode != 0:
            return f"a reconnect cell failed throughput leg attribution: {proc.stderr}"

        # Per-cell sidecars attribute each cell to the host that ran it, rather
        # than to the first manifest copied into the bundle.
        for path in cells.glob("*/cell.json"):
            path.unlink()
        for server, throughput, comparator in (
            ("xray-core", 1000.0, 1200.0),
            ("ferrox", 1000.0, 1200.0),
        ):
            write_fixture(cells, server, 100.0, 8.0, throughput, comparator=comparator)
        for path in cells.glob("*/cell.json"):
            (path.parent / "cpu-vendor").write_text("amd\n")
        baseline.write_text("selftest-vless-raw-down-8|best|0.80|1|raw|amd\n")
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a per-cell vendor sidecar did not govern its own class: {proc.stderr}"
        for path in cells.glob("*/cell.json"):
            (path.parent / "cpu-vendor").write_text("intel\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "an AMD baseline blessed an Intel cell with a sidecar"

    for leg, ratio, filed, want in (
        ("client", 0.50, 0.56, True),
        ("client", 0.40, 0.56, False),
        ("client", 0.30, 0.40, True),
        ("client", 0.29, 0.40, False),
        ("server-threads", 1.29, 1.54, True),
        ("server-threads", 1.70, 1.54, False),
        ("server-cpu", 0.90, 1.00, True),
        ("server-cpu", 0.80, 0.70, True),
        ("server-cpu", 0.81, 0.70, False),
        ("server-cpu", 1.20, 1.00, False),
    ):
        if within_baseline(leg, ratio, filed) != want:
            return (
                f"{leg} at {ratio:.2f}x against a filed {filed:.2f}x was "
                f"read as {not want}: the wrong direction is worse"
            )
    with tempfile.TemporaryDirectory() as missing_dir:
        missing = Path(missing_dir) / "missing.txt"
        try:
            load_baseline(missing, strict=True)
        except OSError:
            pass
        else:
            return "a missing strict baseline was read as an empty one"
        if load_baseline(missing) != {}:
            return "a missing optional baseline was not read as empty"
    print("check-matrix-legs selftest: passed")
    return None


def write_fixture(cells, server, cpu, threads, throughput, ceiling=None, comparator=None,
                  splice=None, client="xray-core"):
    """One scenario for both servers; `cpu`/`threads` None omits the measurement."""
    base = "selftest-vless-raw-down-8"
    scenario = f"{base}--srv-{server}"
    runs = []
    for _ in range(3):
        run = {"throughput_mib_s": throughput, "bytes_moved": 8 * 1024 ** 3}
        if cpu is not None:
            run["server"] = {
                "cpu_millis_per_gib": cpu,
                "threads_peak": threads,
            }
        runs.append(run)
    engines = [
        {"name": client, "runs": runs},
        {"name": "ferrox", "runs": [{"throughput_mib_s": throughput} for _ in range(3)]},
    ]
    if comparator is not None:
        engines.append({
            "name": "xray-core-rust",
            "runs": [{"throughput_mib_s": comparator} for _ in range(3)],
        })
    if splice is not None:
        engines.append({
            "name": "ferrox-splice",
            "runs": [{"throughput_mib_s": splice} for _ in range(3)],
        })
    doc = {
        "scenario": scenario,
        "engines": engines,
        "failures": [],
    }
    if ceiling is not None:
        doc["harness_ceilings_mib_s"] = [ceiling] * 3
    path = cells / scenario / "cell.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))


def run_self(cells, baseline=None, cpu_class="any"):
    command = [sys.executable, __file__, "--cells", str(cells),
               "--cpu-class", cpu_class]
    if baseline is None:
        command.append("--no-baseline")
    else:
        command += ["--baseline", str(baseline)]
    return subprocess.run(command, text=True, capture_output=True, timeout=120)


def main():
    if "--selftest" in sys.argv:
        failure = selftest()
        if failure:
            print(f"::error::check-matrix-legs selftest: {failure}", file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cells", help="cells/ directory")
    parser.add_argument(
        "--cpu-class",
        choices=("any",) + VENDORS,
        default="any",
        help="pin the vendor class, or derive it from the bundle manifest (default any)",
    )
    parser.add_argument(
        "--bases",
        action="store_true",
        help="print the unique scenario bases filed in the baseline and exit",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.90,
        help="a leg below this fraction of the reference is a hole (default 0.90)",
    )
    parser.add_argument(
        "--server-cpu-threshold",
        type=float,
        default=1.0,
        help="ferrox server CPU above this fraction of xray-core's is a hole (default 1.0)",
    )
    parser.add_argument(
        "--server-threads-threshold",
        type=float,
        default=1.0,
        help="ferrox server threads above this fraction of xray-core's is a hole (default 1.0)",
    )
    parser.add_argument(
        "--baseline",
        default=str(Path(__file__).with_name("leg-gaps.txt")),
        help="holes that are filed already; new or worse holes still fail",
    )
    parser.add_argument(
        "--no-baseline", action="store_true", help="fail on every hole"
    )
    args = parser.parse_args()
    if args.bases:
        bases = filed_gap_bases(args.baseline)
        if bases is None:
            return 1
        for base in bases:
            print(base)
        return 0
    if not args.cells:
        parser.error("--cells is required")
    if not Path(args.cells).is_dir():
        print(f"::error::{args.cells} is not a cells directory", file=sys.stderr)
        return 1
    try:
        baseline = {} if args.no_baseline else load_baseline(args.baseline, strict=True)
    except (ValueError, OSError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    grouped, errors = cells_by_scenario(args.cells, args.cpu_class)
    if errors:
        print(
            f"::error::{len(errors)} cell(s) could not be read; the leg attribution "
            "is incomplete",
            file=sys.stderr,
        )
        return 1
    holes, checked, measured = check_grouped(
        grouped,
        args.threshold,
        args.server_cpu_threshold,
        args.server_threads_threshold,
    )
    if checked == 0:
        if not grouped:
            print(
                f"::error::{args.cells} held no cells, so the leg attribution "
                "proved nothing",
                file=sys.stderr,
            )
            return 1
        bases = sorted({key[0] for key in grouped if "setup" not in key[0]})
        print(
            f"::notice::no throughput-bearing reference in {args.cells}; "
            f"leg attribution skipped for "
            f"{len(bases)} scenario base(s): {', '.join(bases)}"
        )

    new, known, fixed = [], [], []
    for hole in holes:
        filed = filed_baseline(
            baseline, hole["base"], hole["leg"], hole.get("vendor")
        )
        if filed is None or hole.get("unmeasured"):
            new.append(hole)
        elif within_baseline(hole["leg"], filed_basis_ratio(hole, filed[2]), filed[0]):
            known.append((hole, filed[1]))
        else:
            new.append(hole)
    seen = {(hole["base"], hole["leg"], hole.get("vendor")) for hole in holes}
    seen_any = {(hole["base"], hole["leg"]) for hole in holes}
    measured_any = {(base, leg) for base, leg, _vendor in measured}
    for key, (ratio, issue, _basis) in sorted(
        baseline.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")
    ):
        base, leg, row_vendor = key
        if row_vendor is not None:
            if (base, leg, row_vendor) not in measured:
                continue
            if (base, leg, row_vendor) in seen:
                continue
        else:
            if (base, leg) not in measured_any:
                continue
            if (base, leg) in seen_any:
                continue
        fixed.append(((base, leg), ratio, issue))

    for hole in new:
        print(f"::error::leg gap: {hole['text']}", file=sys.stderr)
    for hole, issue in known:
        print(f"::warning::known leg gap ({issue}): {hole['text']}", file=sys.stderr)
    for (base, leg), ratio, issue in fixed:
        print(f"::warning::{base} {leg} leg no longer gaps (baseline {ratio:.2f}x, {issue}); remove its line from scripts/leg-gaps.txt", file=sys.stderr)
    vendors = sorted(
        {
            value
            for value in (
                [hole.get("vendor") for hole in holes]
                + [cell.get("_cpu_vendor") for cell in grouped.values()]
            )
            if value
        }
    )
    vendor_label = ",".join(vendors) if vendors else "any"
    print(
        f"legs checked: {checked}, holes: {len(holes)} "
        f"(new {len(new)}, known {len(known)}, fixed {len(fixed)}; "
        f"vendor {vendor_label}, threshold {args.threshold:.2f}, server CPU "
        f"{args.server_cpu_threshold:.2f}, server threads "
        f"{args.server_threads_threshold:.2f})",
        file=sys.stderr,
    )
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main())
