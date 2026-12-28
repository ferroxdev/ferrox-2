"""Fail a cell whose engine under test is below another comparator's median.

The harness already decides this once, on the `never_below` rows it publishes: a
`throughput (engine vs comparator)` row fails the cell when the whole interval
sits under that comparator's median, unless the engine alone already reaches the
cell's one-hop ceiling. This check does not restate the rule; it reads the verdict
the harness wrote and turns the gaps filed in `scripts/comparator-gaps.txt` into
warnings, so a new loss fails the matrix and a known one is fixed rather than
re-noticed on every run.
"""

import argparse
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path

TOLERANCE = 0.10
# A reference deficit only counts below the 90% floor; a peer deficit counts below parity.
THRESHOLD = 0.90
VENDORS = ("intel", "amd", "apple")
FERRORX_IMPLEMENTATIONS = ("ferrox", "ferrox-splice")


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
        if override not in VENDORS:
            raise SystemExit(
                f"::error::--cpu-class must be any, intel, amd or apple, got {override!r}"
            )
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


def load_baseline(path):
    """(scenario, comparator, vendor) -> (filed ratio, issue).

    A trailing vendor field confines a row to that CPU class; a row without one
    applies to every class, which is what older entries mean.
    """
    filed = {}
    try:
        lines = Path(path).read_text().splitlines()
    except OSError as exc:
        raise SystemExit(f"::error::{path}: {exc}") from exc
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) not in (4, 5):
            raise SystemExit(
                f"::error::{path}:{number}: want scenario|comparator|ratio|issue[|vendor], "
                f"got {line!r}"
            )
        scenario, comparator, ratio, issue = parts[:4]
        if not scenario or not comparator:
            raise SystemExit(
                f"::error::{path}:{number}: a baseline needs both a scenario and a comparator"
            )
        vendor = parts[4] if len(parts) == 5 else None
        vendor = vendor or None
        if vendor is not None and vendor not in VENDORS:
            raise SystemExit(
                f"::error::{path}:{number}: vendor {vendor!r} is not intel, amd or apple"
            )
        try:
            value = float(ratio)
        except ValueError as exc:
            raise SystemExit(f"::error::{path}:{number}: {line!r}: {exc}") from exc
        if not math.isfinite(value) or not 0.0 < value < 1.0:
            raise SystemExit(
                f"::error::{path}:{number}: a filed deficit is between 0 and 1, got {ratio!r}"
            )
        key = (scenario, comparator, vendor)
        if key in filed:
            raise SystemExit(
                f"::error::{path}:{number}: duplicate baseline for {scenario} / "
                f"{comparator} / {vendor or 'any'}"
            )
        filed[key] = (value, issue)
    return filed


def filed_baseline(baseline, scenario, comparator, vendor):
    """The row that governs this host: the vendor's own, else the classless one."""
    if vendor is not None:
        filed = baseline.get((scenario, comparator, vendor))
        if filed is not None:
            return filed
    return baseline.get((scenario, comparator, None))


def comparator_of(label):
    """The peer named in `throughput (engine vs comparator)`."""
    if " vs " not in label:
        return ""
    return label.split(" vs ", 1)[1].rstrip(")").strip()


def carried_evidence(cell):
    """A cell with rows, or a single-engine measurement that actually ran."""
    return bool(cell.get("rows")) or (
        cell.get("reference") is None
        and any(engine.get("runs") for engine in cell.get("engines") or [])
    )


def deficits(cells_dir, override="any"):
    """Every gating throughput row under its comparator, plus the comparators observed."""
    found = []
    paired = set()
    observed = set()
    fallback = cpu_vendor(cells_dir, override)
    for path in sorted(Path(cells_dir).glob("*/cell.json")):
        cell = load(path)
        if cell is None:
            raise SystemExit(f"::error::{path}: a cell the matrix renders cannot be checked")
        scenario = cell.get("scenario") or path.parent.name
        vendor = cell_vendor(path, override, fallback)
        for row in cell.get("rows", []):
            label = str(row.get("label", ""))
            if not label.startswith("throughput"):
                continue
            comparator = comparator_of(label)
            if comparator in FERRORX_IMPLEMENTATIONS or not comparator:
                continue
            peer = row.get("never_below") is True
            if not peer and row.get("gates") is not True and not row.get("filed"):
                continue
            own = row.get("own_mib_s")
            other = row.get("comparator_mib_s")
            if peer:
                ratio = row.get("ratio")
                deficit = row.get("deficit") is True
            else:
                interval = row.get("interval") or {}
                ratio = interval.get("mid")
                high = interval.get("high")
                deficit = isinstance(high, (int, float)) and high < THRESHOLD
            observed.add((scenario, comparator, vendor))
            if peer:
                paired.add((scenario, comparator, vendor))
            if row.get("gates") is False and not row.get("filed"):
                continue
            if not deficit:
                continue
            if isinstance(ratio, float) and not math.isfinite(ratio):
                raise SystemExit(
                    f"::error::{scenario}: a deficit row has a non-finite ratio: {label!r}"
                )
            if not peer and isinstance(ratio, (int, float)) and ratio >= THRESHOLD:
                continue
            if not isinstance(ratio, (int, float)):
                raise SystemExit(
                    f"::error::{scenario}: a deficit row names no comparator or ratio: {label!r}"
                )
            if isinstance(own, (int, float)) and isinstance(other, (int, float)) and own >= other:
                raise SystemExit(
                    f"::error::{scenario} {label}: flagged a deficit its own medians do not "
                    f"show ({own} MiB/s against {other} MiB/s)"
                )
            found.append(
                {
                    "scenario": scenario,
                    "comparator": comparator,
                    "ratio": float(ratio),
                    "vendor": vendor,
                    "text": f"{scenario} {label}: {ratio:.2f}x of {comparator}",
                }
            )
    return found, paired, observed


def worse_than_filed(ratio, filed):
    """A measured deficit worse than its filed one by more than the tolerance."""
    return ratio < filed - TOLERANCE - 1e-9


def report(found, observed, baseline, stream=sys.stderr):
    """Errors for new or worse deficits; warnings for filed, fixed and unpaired ones."""
    new, known, fixed, unpaired = [], [], [], []
    for hole in found:
        filed = filed_baseline(
            baseline, hole["scenario"], hole["comparator"], hole.get("vendor")
        )
        if filed is None or worse_than_filed(hole["ratio"], filed[0]):
            new.append(hole)
        else:
            known.append((hole, filed[1]))
    seen = {
        (hole["scenario"], hole["comparator"], hole.get("vendor")) for hole in found
    }
    seen_any = {(hole["scenario"], hole["comparator"]) for hole in found}
    observed_any = {(scenario, comparator) for scenario, comparator, _vendor in observed}
    present_vendors = {vendor for _scenario, _comparator, vendor in observed}
    for key, (ratio, issue) in sorted(
        baseline.items(), key=lambda item: (item[0][0], item[0][1], item[0][2] or "")
    ):
        scenario, comparator, row_vendor = key
        if row_vendor is not None:
            if (scenario, comparator, row_vendor) not in observed:
                if row_vendor in present_vendors:
                    unpaired.append(((scenario, comparator), ratio, issue))
                continue
            if (scenario, comparator, row_vendor) in seen:
                continue
            fixed.append(((scenario, comparator), ratio, issue))
            continue
        if (scenario, comparator) not in observed_any:
            unpaired.append(((scenario, comparator), ratio, issue))
            continue
        if (scenario, comparator) in seen_any:
            continue
        fixed.append(((scenario, comparator), ratio, issue))
    for hole in new:
        print(f"::error::per-comparator deficit: {hole['text']}", file=stream)
    for hole, issue in known:
        print(f"::warning::known per-comparator deficit ({issue}): {hole['text']}", file=stream)
    for (scenario, comparator), ratio, issue in unpaired:
        print(
            f"::warning::{scenario} {comparator} was not paired this run (baseline {ratio:.2f}x, "
            f"{issue}); the line stays filed",
            file=stream,
        )
    for (scenario, comparator), ratio, issue in fixed:
        print(
            f"::warning::{scenario} {comparator} no longer gaps (baseline {ratio:.2f}x, "
            f"{issue}); remove its line from scripts/comparator-gaps.txt",
            file=stream,
        )
    vendors = sorted(
        {
            value
            for value in (
                [hole.get("vendor") for hole in found]
                + [vendor for _scenario, _comparator, vendor in observed]
            )
            if value
        }
    )
    vendor_label = ",".join(vendors) if vendors else "any"
    print(
        f"per-comparator rows checked: {len(found)} "
        f"(new {len(new)}, known {len(known)}, fixed {len(fixed)}, "
        f"unpaired {len(unpaired)}; vendor {vendor_label}, "
        f"reference floor {THRESHOLD:.2f}, peer floor 1.00, tolerance {TOLERANCE:.2f})",
        file=stream,
    )
    return 1 if new else 0


def write_fixture(
    cells,
    scenario,
    comparator,
    ratio,
    deficit=True,
    runner_bound=False,
    gates=True,
    filed=False,
):
    own = ratio * 1000.0
    doc = {
        "scenario": scenario,
        "rows": [
            {
                "label": f"throughput (ferrox vs {comparator})",
                "gates": gates,
                "never_below": True,
                "own_mib_s": own,
                "comparator_mib_s": 1000.0,
                "ratio": ratio,
                "deficit": deficit,
                "runner_bound": runner_bound,
                **({"filed": True} if filed else {}),
            }
        ],
    }
    path = Path(cells) / scenario / "cell.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))


def write_reference_fixture(cells, scenario, comparator, ratio, gates=True, filed=False):
    doc = {
        "scenario": scenario,
        "rows": [
            {
                "label": f"throughput (ferrox vs {comparator})",
                "gates": gates,
                "interval": {"low": ratio - 0.01, "mid": ratio, "high": ratio + 0.01},
                **({"filed": True} if filed else {}),
            }
        ],
    }
    path = Path(cells) / scenario / "cell.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc))


def run_self(cells, baseline, allow_empty=False, cpu_class="any"):
    command = [sys.executable, __file__, "--cells", str(cells)]
    command += ["--baseline", str(baseline)] if baseline else ["--no-baseline"]
    command += ["--cpu-class", cpu_class]
    if allow_empty:
        command.append("--allow-empty")
    return subprocess.run(command, text=True, capture_output=True, timeout=120)


def selftest():
    with tempfile.TemporaryDirectory() as temp:
        cells = Path(temp) / "cells"
        baseline = Path(temp) / "comparator-gaps.txt"
        write_fixture(cells, "vless-raw-down-8--srv-ferrox", "zray-core", 0.24)
        write_fixture(
            cells, "vless-ws-down-8--srv-ferrox", "aether", 0.90, deficit=False, runner_bound=True
        )
        above = Path(temp) / "above"
        write_fixture(above, "vless-grpc-down-8--srv-ferrox", "aether", 0.91)
        settled = Path(temp) / "settled"
        write_fixture(
            settled, "vless-grpc-down-8--srv-ferrox", "aether", 0.91, deficit=False
        )

        baseline.write_text("# none\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a deficit with no filed line passed the check"
        if "vless-raw-down-8--srv-ferrox" not in proc.stderr:
            return f"the error does not name the cell: {proc.stderr}"

        proc = run_self(above, None)
        if proc.returncode == 0:
            return f"a peer deficit above the 0.90 reference floor passed: {proc.stderr}"
        baseline.write_text("vless-grpc-down-8--srv-ferrox|aether|0.90|359\n")
        proc = run_self(above, baseline)
        if proc.returncode != 0:
            return (
                "a filed peer deficit above the 0.90 reference floor failed: "
                f"{proc.stderr}"
            )

        pinned = Path(temp) / "pinned"
        write_fixture(
            pinned, "vless-raw-up-1--srv-xray-core", "clash-rs", 0.24, gates=False
        )
        proc = run_self(pinned, None)
        if proc.returncode != 0:
            return f"a pinned opt-in comparator failed: {proc.stderr}"

        baseline.write_text("vless-raw-down-8--srv-ferrox|zray-core|0.20|359\n")
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a filed deficit failed: {proc.stderr}"

        already = Path(temp) / "already"
        write_fixture(already, "vless-raw-down-8--srv-ferrox", "zray-core", 0.24, gates=False, filed=True)
        proc = run_self(already, baseline)
        if proc.returncode != 0:
            return f"a deficit the bench already filed failed: {proc.stderr}"
        if "no longer gaps" in proc.stderr:
            return f"a filed row was called fixed: {proc.stderr}"
        if "known per-comparator deficit" not in proc.stderr:
            return f"a filed row was not recognised as known: {proc.stderr}"

        reference = Path(temp) / "reference"
        write_reference_fixture(
            reference, "tuic-raw-up-1--srv-ferrox", "sing-box", 0.24
        )
        proc = run_self(reference, None)
        if proc.returncode == 0:
            return "an unfiled reference deficit passed"
        baseline.write_text("tuic-raw-up-1--srv-ferrox|sing-box|0.20|204\n")
        proc = run_self(reference, baseline)
        if proc.returncode != 0:
            return f"a filed reference deficit failed: {proc.stderr}"
        if "known per-comparator deficit" not in proc.stderr:
            return f"a filed reference row was not recognised as known: {proc.stderr}"
        baseline.write_text("tuic-raw-up-1--srv-ferrox|sing-box|0.40|204\n")
        proc = run_self(reference, baseline)
        if proc.returncode == 0:
            return "a reference deficit worse than its filed ratio passed"

        write_reference_fixture(
            reference, "tuic-raw-up-1--srv-ferrox", "sing-box", 0.24, gates=False, filed=True
        )
        baseline.write_text("tuic-raw-up-1--srv-ferrox|sing-box|0.20|204\n")
        proc = run_self(reference, baseline)
        if proc.returncode != 0:
            return f"a reference deficit the bench filed failed: {proc.stderr}"
        if "no longer gaps" in proc.stderr:
            return f"a filed reference row was called fixed: {proc.stderr}"

        fixed_reference = Path(temp) / "fixed-reference"
        write_reference_fixture(
            fixed_reference, "tuic-raw-up-1--srv-xray-core", "sing-box", 0.91
        )
        baseline.write_text("tuic-raw-up-1--srv-xray-core|sing-box|0.20|204\n")
        proc = run_self(fixed_reference, baseline)
        if proc.returncode != 0:
            return f"a fixed reference row failed: {proc.stderr}"
        if "no longer gaps" not in proc.stderr:
            return f"a fixed reference row was not reported: {proc.stderr}"

        baseline.write_text(
            "vless-raw-down-8--srv-ferrox|zray-core|0.20|359|intel\n"
        )
        proc = run_self(cells, baseline, cpu_class="intel")
        if proc.returncode != 0:
            return f"a filed vendor deficit failed on its own vendor: {proc.stderr}"
        proc = run_self(cells, baseline, cpu_class="amd")
        if proc.returncode == 0:
            return "a vendor row governed another vendor"

        baseline.write_text(
            "vless-raw-down-8--srv-ferrox|zray-core|0.20|359\n"
            "vless-raw-down-8--srv-ferrox|zray-core|0.40|359|intel\n"
        )
        proc = run_self(cells, baseline, cpu_class="intel")
        if proc.returncode == 0:
            return "a vendor row did not override the classless row"
        proc = run_self(cells, baseline, cpu_class="amd")
        if proc.returncode != 0:
            return f"the classless row stopped governing amd: {proc.stderr}"

        baseline.write_text("vless-grpc-down-8--srv-ferrox|aether|0.50|359|intel\n")
        proc = run_self(settled, baseline, cpu_class="intel")
        if proc.returncode != 0:
            return f"a fixed vendor row failed: {proc.stderr}"
        if "no longer gaps" not in proc.stderr:
            return f"a fixed vendor row was not reported: {proc.stderr}"
        proc = run_self(settled, baseline, cpu_class="amd")
        if proc.returncode != 0:
            return f"another vendor's fixed row failed: {proc.stderr}"
        if "no longer gaps" in proc.stderr:
            return f"another vendor's row was reported fixed: {proc.stderr}"

        baseline.write_text("vless-raw-down-8--srv-ferrox|zray-core|0.40|359\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0:
            return "a deficit worse than its filed ratio passed"

        baseline.write_text("vless-raw-down-8--srv-ferrox|zray-core|0.40|359\n")
        proc = run_self(cells, None)
        if proc.returncode == 0:
            return "--no-baseline did not fail a deficit"

        baseline.write_text(
            "vless-raw-down-8--srv-ferrox|zray-core|0.24|359\n"
            "vless-ws-down-8--srv-ferrox|aether|0.50|359\n"
        )
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a cell whose peer row is not a deficit passed: {proc.stderr}"
        if "no longer gaps" not in proc.stderr:
            return f"a filed line whose cell no longer gaps was not reported: {proc.stderr}"

        baseline.write_text(
            "vless-raw-down-8--srv-ferrox|zray-core|0.24|359\n"
            "vless-raw-down-8--srv-ferrox|sing-box|0.50|359\n"
        )
        proc = run_self(cells, baseline)
        if proc.returncode != 0:
            return f"a filed line whose peer did not run failed: {proc.stderr}"
        if "was not paired" not in proc.stderr:
            return f"a filed line whose peer did not run was not reported: {proc.stderr}"
        if "no longer gaps" in proc.stderr:
            return f"a filed line whose peer did not run was called fixed: {proc.stderr}"

        baseline.write_text("vless-raw-down-8--srv-ferrox|zray-core|nan|359\n")
        proc = run_self(cells, baseline)
        if proc.returncode == 0 or "between 0 and 1" not in proc.stderr:
            return f"a non-finite baseline ratio was accepted: {proc.stderr}"

        nonfinite = Path(temp) / "nonfinite"
        write_fixture(nonfinite, "vless-raw-down-8--srv-ferrox", "zray-core", float("nan"))
        proc = run_self(nonfinite, None)
        if proc.returncode == 0 or "non-finite ratio" not in proc.stderr:
            return f"a non-finite cell ratio was accepted: {proc.stderr}"

        if worse_than_filed(0.30, 0.40):
            return "a deterioration of exactly the tolerance was rejected"
        if not worse_than_filed(0.29, 0.40):
            return "a genuine deterioration was accepted as within tolerance"

        blank = Path(temp) / "blank"
        (blank / "vless-raw-down-8--srv-ferrox").mkdir(parents=True)
        (blank / "vless-raw-down-8--srv-ferrox" / "cell.json").write_text(
            json.dumps({"scenario": "vless-raw-down-8--srv-ferrox", "rows": []})
        )
        proc = run_self(blank, None)
        if proc.returncode == 0:
            return "a cells directory whose cells carry no rows passed without --allow-empty"

        measurement = Path(temp) / "measurement"
        (measurement / "warp-gool-down-8-shard2").mkdir(parents=True)
        (measurement / "warp-gool-down-8-shard2" / "cell.json").write_text(
            json.dumps(
                {
                    "scenario": "warp-gool-down-8-shard2",
                    "reference": None,
                    "engines": [{"name": "ferrox", "runs": [{"repeat": 1}]}],
                    "rows": [],
                    "gate_passed": True,
                }
            )
        )
        proc = run_self(measurement, None)
        if proc.returncode != 0:
            return f"a single-engine measurement failed the comparator check: {proc.stderr}"
        if "no per-comparator row was paired" not in proc.stderr:
            return f"a single-engine measurement was not reported as unpaired: {proc.stderr}"

        no_peer = Path(temp) / "no-peer"
        (no_peer / "vless-raw-down-8--srv-ferrox").mkdir(parents=True)
        (no_peer / "vless-raw-down-8--srv-ferrox" / "cell.json").write_text(
            json.dumps(
                {
                    "scenario": "vless-raw-down-8--srv-ferrox",
                    "rows": [{"label": "throughput", "gates": True}],
                }
            )
        )
        proc = run_self(no_peer, None)
        if proc.returncode != 0:
            return f"a two-engine run with only reference rows failed: {proc.stderr}"
        if "no per-comparator row was paired" not in proc.stderr:
            return f"a run with only reference rows was not warned: {proc.stderr}"

        empty = Path(temp) / "empty"
        empty.mkdir()
        proc = run_self(empty, None)
        if proc.returncode == 0:
            return "an empty cells directory passed without --allow-empty"
        proc = run_self(empty, None, allow_empty=True)
        if proc.returncode != 0:
            return f"--allow-empty did not accept an empty cells directory: {proc.stderr}"

        # Per-cell sidecars attribute each cell to the host that ran it, rather
        # than to the first manifest copied into the bundle.
        sidecar = Path(temp) / "sidecar"
        write_fixture(sidecar, "vless-raw-down-8--srv-ferrox", "zray-core", 0.24)
        (sidecar / "vless-raw-down-8--srv-ferrox" / "cpu-vendor").write_text("amd\n")
        baseline.write_text("vless-raw-down-8--srv-ferrox|zray-core|0.20|359|amd\n")
        proc = run_self(sidecar, baseline)
        if proc.returncode != 0:
            return f"a per-cell vendor sidecar did not govern its own class: {proc.stderr}"
        (sidecar / "vless-raw-down-8--srv-ferrox" / "cpu-vendor").write_text("intel\n")
        proc = run_self(sidecar, baseline)
        if proc.returncode == 0:
            return "an AMD baseline blessed an Intel cell with a sidecar"
    print("check-comparator-rows selftest: passed")
    return None


def main():
    if "--selftest" in sys.argv:
        failure = selftest()
        if failure:
            print(f"::error::check-comparator-rows selftest: {failure}", file=sys.stderr)
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cells", required=True, help="cells/ directory")
    parser.add_argument(
        "--baseline",
        default=str(Path(__file__).with_name("comparator-gaps.txt")),
        help="deficits filed already; new or worse ones still fail",
    )
    parser.add_argument("--no-baseline", action="store_true", help="fail on every deficit")
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="accept a cells directory with no paired comparator row",
    )
    parser.add_argument(
        "--cpu-class",
        default="any",
        help="pin the vendor class, or derive it from the bundle manifest (default any)",
    )
    args = parser.parse_args()
    if not Path(args.cells).is_dir():
        parser.error(f"{args.cells} is not a directory")
    baseline = {} if args.no_baseline else load_baseline(args.baseline)
    found, paired, observed = deficits(args.cells, args.cpu_class)
    if not paired and not args.allow_empty:
        carried = False
        for path in Path(args.cells).glob("*/cell.json"):
            cell = load(path)
            if cell is not None and carried_evidence(cell):
                carried = True
                break
        if not carried:
            print(
                "::error::no cell carried a row; the check would pass on nothing",
                file=sys.stderr,
            )
            return 1
        print(
            "::warning::no per-comparator row was paired; every row in the cells "
            "names no peer, so this run gates no comparator",
            file=sys.stderr,
        )
    return report(found, observed, baseline)


if __name__ == "__main__":
    sys.exit(main())
