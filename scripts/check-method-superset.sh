#!/usr/bin/env bash
# The method matrix is a claim about a superset, so it gets a checker.
#
# Three rules, and the second and third are the superset:
#   1. a row names a state from a closed vocabulary, a layer, at least one
#      reference path that exists on disk, and a note;
#   2. every method this tree already carries has a row — every
#      `Support::Implemented` method string in `vless.rs` above `#[cfg(test)]`
#      and every page under `docs/function/`;
#   3. every method any of the three pinned trees carries has a row — every
#      directory in their method catalogues is cited by at least one row.
#
# Rule 3 needs the pinned checkouts. A source that `upstream/pins.toml` names
# and that is not on disk fails rather than skipping: a gate that cannot run
# says so, and `CHECK_SUPERSET_UPSTREAM=0` is the one way to say so without a
# red. A citation under a source that `pins.toml` no longer names is provenance
# from a retired comparator and is not existence-checked.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
root="${FERROX_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$root"

python3 - <<'EOF'
import os
import re
import sys

root = os.getcwd()
matrix = os.path.join(root, "docs/method-superset.md")
vless = os.path.join(root, "crates/ferrox-core/src/vless.rs")
pages = os.path.join(root, "docs/function")
pins = os.path.join(root, "upstream/pins.toml")
matrix_md = os.path.join(root, "docs/matrix.md")
parity = os.path.join(root, "docs/xray-parity.md")

STATES = {"implemented", "partial", "planned", "refused", "not-scheduled"}
LAYERS = {
    "protocol", "front", "carrier", "security", "multiplex",
    "obfuscation", "record", "engine", "surface",
}
CATALOGUES = [
    "upstream/xray-core/proxy",
    "upstream/xray-core/transport/internet",
    "upstream/sing-box/protocol",
    "upstream/sing-box/transport",
    "upstream/xray-rust/crates",
]
EXTRAS = [
    "upstream/xray-rust/fuzz",
]

fails = []
rows = {}
cited = set()


def load_rows():
    with open(matrix, encoding="utf-8") as f:
        text = f.read()
    match = re.search(
        r"<!-- matrix:begin -->(.*?)<!-- matrix:end -->", text, re.S
    )
    if not match:
        fails.append("docs/method-superset.md: no matrix between the markers")
        return
    for number, line in enumerate(match.group(1).splitlines(), 1):
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip().replace("\\|", "|")
                 for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        if not cells:
            fails.append(f"docs/method-superset.md:{number}: empty row")
            continue
        if cells[0] in ("row", "") or set(cells[0]) == {"-"}:
            continue
        if len(cells) != 5:
            fails.append(f"docs/method-superset.md:{number}: expected 5 cells, "
                         f"got {len(cells)}")
            continue
        if cells[0] in rows:
            fails.append(f"docs/method-superset.md:{number}: row {cells[0]!r} "
                         "is declared twice")
            continue
        rows[cells[0]] = {
            "layer": cells[1],
            "state": cells[2],
            "references": cells[3],
            "note": cells[4],
        }
        cited.update(ref.strip() for ref in cells[3].split(",") if ref.strip())
    if not rows:
        fails.append("docs/method-superset.md: the matrix has no rows")


def check_rows(sources):
    for name, row in sorted(rows.items()):
        if row["state"] not in STATES:
            fails.append(f"{name}: state {row['state']!r} is not one of "
                         f"{', '.join(sorted(STATES))}")
        if row["layer"] not in LAYERS:
            fails.append(f"{name}: layer {row['layer']!r} is not one of "
                         f"{', '.join(sorted(LAYERS))}")
        if not row["note"]:
            fails.append(f"{name}: a row must carry a note")
        if not row["references"]:
            fails.append(f"{name}: no reference path, so the row proves nothing")
            continue
        valid = 0
        for path in row["references"].split(","):
            path = path.strip()
            if not path or path.startswith("#"):
                continue
            valid += 1
            if os.environ.get("CHECK_SUPERSET_UPSTREAM") == "0" and path.startswith("upstream/"):
                continue
            if path.startswith("upstream/") and path.split("/", 2)[1] not in sources:
                continue
            if not os.path.exists(os.path.join(root, path)):
                fails.append(f"{name}: reference `{path}` does not exist")
        if valid == 0:
            fails.append(f"{name}: no reference path, so the row proves nothing")


def check_in_flight():
    noted = set(rows)
    for row in rows.values():
        noted.update(re.findall(r"`([^`]+)`", row["note"]))
    with open(vless, encoding="utf-8") as f:
        head = f.read().split("#[cfg(test)]", 1)[0]
    for method in sorted(set(re.findall(r'"vless-[a-z0-9-]+"', head))):
        method = method.strip('"')
        if method not in noted:
            fails.append(f"`{method}` is an implemented method string in "
                         "vless.rs and no matrix row names it")
    for page in sorted(os.listdir(pages)):
        if not page.endswith(".md"):
            continue
        key = page[:-3]
        if key not in rows:
            fails.append(f"docs/function/{page} is a method page and no "
                         "matrix row is named for it")


def read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def readme_rows():
    if not os.path.isfile(matrix_md):
        fails.append("docs/matrix.md is missing, so its rows cannot be reconciled")
        return {}
    found = {}
    for line in read_text(matrix_md).splitlines():
        if not line.startswith("|"):
            continue
        cells = [c.strip().replace("\\|", "|")
                 for c in re.split(r"(?<!\\)\|", line)[1:-1]]
        if len(cells) < 5 or not re.fullmatch(r"\d+", cells[0]):
            continue
        if cells[0] in found:
            fails.append(f"docs/matrix.md row {cells[0]} is declared twice")
            continue
        state = re.match(r"[a-z-]+", cells[2])
        found[cells[0]] = {
            "state": state.group(0) if state else "",
            "note": cells[3],
        }
    return found


def check_prose():
    documented = readme_rows()
    code_rows = {
        "156": [
            ("crates/ferrox-app/src/conn.rs", "read_proxy_header"),
            ("crates/ferrox-app/src/config.rs",
             "accept_proxy_protocol_reads_the_carrier_and_sockopt_spellings"),
        ],
        "44": [
            ("crates/ferrox-app/src/proxy.rs",
             "a_freedom_proxy_protocol_writes_the_v2_header"),
        ],
        "157": [
            ("crates/ferrox-app/src/sockopt.rs", "custom_options_are_typed"),
        ],
    }
    for number, evidence in code_rows.items():
        row = documented.get(number)
        if row is None:
            fails.append(f"docs/matrix.md has no row {number}, so its state is "
                         "unverified")
            continue
        if row["state"] != "implemented":
            fails.append(f"docs/matrix.md row {number} is {row['state']!r}, but the "
                         "code and its test exist")
        for path, needle in evidence:
            full = os.path.join(root, path)
            if not os.path.isfile(full):
                fails.append(f"docs/matrix.md row {number}: {path} is missing")
            elif needle not in read_text(full):
                fails.append(f"docs/matrix.md row {number}: {path} does not contain "
                             f"`{needle}`")
    row78 = documented.get("78")
    if row78 is None:
        fails.append("docs/matrix.md has no row 78, so the finalmask list is "
                     "unverified")
    elif "`filter`" not in row78["note"]:
        fails.append("docs/matrix.md row 78 does not name `filter`")
    finalmask = rows.get("finalmask")
    if finalmask is None:
        fails.append("docs/method-superset.md has no finalmask row")
    else:
        if "`filter`" not in finalmask["note"]:
            fails.append("docs/method-superset.md finalmask row does not name "
                         "`filter`")
        if row78 is not None and row78["state"] != finalmask["state"]:
            fails.append("docs/matrix.md row 78 is "
                         f"{row78['state']!r}, but docs/method-superset.md "
                         f"finalmask is {finalmask['state']!r}")
    row152 = documented.get("152")
    if row152 is None:
        fails.append("docs/matrix.md has no row 152, so the engine ledger is "
                     "unverified")
    else:
        for name in ("engine-stats", "engine-policy"):
            row = rows.get(name)
            if row is None:
                fails.append(f"docs/method-superset.md has no {name} row")
            elif row["state"] != row152["state"]:
                fails.append(f"docs/method-superset.md row {name} is "
                             f"{row['state']!r}, but matrix row 152 is "
                             f"{row152['state']!r}")
    row146 = documented.get("146")
    if row146 is None:
        fails.append("docs/matrix.md has no row 146, so the API ledger is "
                     "unverified")
    else:
        row = rows.get("engine-api")
        if row is None:
            fails.append("docs/method-superset.md has no engine-api row")
        elif row["state"] != row146["state"]:
            fails.append("docs/method-superset.md row engine-api is "
                         f"{row['state']!r}, but matrix row 146 is "
                         f"{row146['state']!r}")
    obfs = rows.get("obfs-finalmask")
    if obfs is not None:
        for mask in ("noise", "udphop", "xdns", "xicmp"):
            if mask not in obfs["note"]:
                fails.append("docs/method-superset.md obfs-finalmask row does "
                             f"not name `{mask}`")
    if not os.path.isfile(parity):
        fails.append("docs/xray-parity.md is missing, so its finalmask list is "
                     "unverified")
    elif "`filter`" not in read_text(parity):
        fails.append("docs/xray-parity.md finalmask row does not name `filter`")


def pinned_sources():
    names = []
    if not os.path.isfile(pins):
        fails.append("upstream/pins.toml is missing, so no reference can be "
                     "verified")
        return names
    with open(pins, encoding="utf-8") as f:
        for line in f:
            match = re.match(r"^\[sources\.([A-Za-z0-9_-]+)\]", line)
            if match:
                names.append(match.group(1))
    return names


def covered(path):
    return any(reference == path or reference.startswith(path + "/")
               for reference in cited)


def check_upstream(sources):
    if os.environ.get("CHECK_SUPERSET_UPSTREAM") == "0":
        print("note: CHECK_SUPERSET_UPSTREAM=0, the pinned methods were not "
              "verified")
        return 0
    for catalogue in CATALOGUES:
        full = os.path.join(root, catalogue)
        if not os.path.isdir(full):
            fails.append(f"{catalogue} is not on disk, so its methods are "
                         "unverified")
            continue
        for child in sorted(os.listdir(full)):
            if child.startswith("."):
                continue
            path = f"{catalogue}/{child}"
            if not os.path.isdir(os.path.join(full, child)):
                continue
            if not covered(path):
                fails.append(f"`{path}` is a method directory in a pinned "
                             "tree and no matrix row cites it")
    for extra in EXTRAS:
        if not os.path.isdir(os.path.join(root, extra)):
            fails.append(f"{extra} is not on disk, so its methods are "
                         "unverified")
        elif not covered(extra):
            fails.append(f"`{extra}` is a method directory in a pinned tree "
                         "and no matrix row cites it")
    missing = [name for name in ("xray-core", "sing-box", "xray-rust")
               if name not in sources]
    if missing:
        fails.append(f"pins.toml does not name {', '.join(missing)}, so the "
                     "matrix is only checked against what is pinned")
    return len(CATALOGUES) + len(EXTRAS)


load_rows()
sources = pinned_sources()
check_rows(sources)
check_in_flight()
check_prose()
catalogues = check_upstream(sources)

checked = 0
for name, row in rows.items():
    for path in row["references"].split(","):
        path = path.strip()
        if path and os.path.exists(os.path.join(root, path)):
            checked += 1

if fails:
    for line in fails:
        print(f"check-method-superset: {line}", file=sys.stderr)
    print(f"check-method-superset: {len(fails)} problem(s), "
          f"{checked} reference(s) agreed", file=sys.stderr)
    sys.exit(1)

sources_label = ("0 pinned source(s) (not checked)"
                 if os.environ.get("CHECK_SUPERSET_UPSTREAM") == "0"
                 else "3 pinned source(s)")
print(f"check-method-superset: {len(rows)} row(s) over {catalogues} catalogue(s) "
      f"and {sources_label}, {checked} reference path(s) agreed")
EOF

# A rule that cannot fail is a rule that has not been written, so the gate
# proves it fails on a synthetic root: one catalogue the row stops citing, one
# state outside the vocabulary, and one row renamed away from its page.
selftest="$(mktemp -d)"
trap 'rm -rf "$selftest"' EXIT
mkdir -p "$selftest/docs/function" "$selftest/crates/ferrox-core/src" \
    "$selftest/crates/ferrox-app/src" "$selftest/upstream"
for catalogue in upstream/xray-core/proxy \
    upstream/xray-core/transport/internet \
    upstream/sing-box/protocol \
    upstream/sing-box/transport \
    upstream/xray-rust/crates; do
  mkdir -p "$selftest/$catalogue/probe"
done
for extra in upstream/xray-rust/fuzz; do
  mkdir -p "$selftest/$extra"
done
printf '[sources.xray-core]\n[sources.sing-box]\n[sources.xray-rust]\n' \
    > "$selftest/upstream/pins.toml"
printf 'let support = Support::Implemented { method: "vless-probe" };\n#[cfg(test)]\n' \
    > "$selftest/crates/ferrox-core/src/vless.rs"
printf '# page\n' > "$selftest/docs/function/probe-page.md"
printf 'fn read_proxy_header() {}\n' > "$selftest/crates/ferrox-app/src/conn.rs"
printf 'fn accept_proxy_protocol_reads_the_carrier_and_sockopt_spellings() {}\n' \
    > "$selftest/crates/ferrox-app/src/config.rs"
printf 'fn a_freedom_proxy_protocol_writes_the_v2_header() {}\n' \
    > "$selftest/crates/ferrox-app/src/proxy.rs"
printf 'fn custom_options_are_typed() {}\n' \
    > "$selftest/crates/ferrox-app/src/sockopt.rs"
printf '| # | method | state | notes | supported today by |\n| --- | --- | --- | --- | --- |\n| 78 | finalmask | implemented | `filter` | — |\n| 152 | stats | implemented | — | — |\n| 146 | api | implemented | — | — |\n| 156 | proxy | implemented | — | — |\n| 44 | proxy | implemented | — | — |\n| 157 | sockopt | implemented | — | — |\n' \
    > "$selftest/docs/matrix.md"
printf '| finalmask | `filter` |\n' > "$selftest/docs/xray-parity.md"
refs="upstream/xray-core/proxy/probe, upstream/xray-core/transport/internet/probe, upstream/sing-box/protocol/probe, upstream/sing-box/transport/probe, upstream/xray-rust/crates/probe, upstream/xray-rust/fuzz, crates/ferrox-core/src/vless.rs"
matrix="$selftest/docs/method-superset.md"
printf '<!-- matrix:begin -->\n| row | layer | state | references | note |\n| --- | --- | --- | --- | --- |\n| probe-page | surface | implemented | %s | carries `vless-probe` |\n| finalmask | obfuscation | implemented | upstream/xray-core/transport/internet/probe, docs/function/probe-page.md | `filter` |\n| obfs-finalmask | obfuscation | planned | upstream/xray-core/transport/internet/probe | noise, udphop, xdns, xicmp |\n| engine-api | engine | implemented | upstream/xray-core/proxy/probe, docs/function/probe-page.md | api |\n| engine-stats | engine | implemented | upstream/xray-core/proxy/probe, docs/function/probe-page.md | stats |\n| engine-policy | engine | implemented | upstream/xray-core/proxy/probe, docs/function/probe-page.md | policy |\n<!-- matrix:end -->\n' \
    "$refs" > "$matrix"

expect() {
  local want="$1" label="$2" out
  out="$(FERROX_ROOT="$selftest" CHECK_SUPERSET_UPSTREAM=1 "$script" 2>&1)" && {
    echo "::error::self-test: the $label mutation still passes, so the gate cannot fail"
    exit 1
  }
  if ! grep -q "$want" <<<"$out"; then
    echo "::error::self-test: the $label mutation failed for the wrong reason: $out"
    exit 1
  fi
}

sed -i.bak 's#upstream/xray-rust/fuzz##' "$matrix"
expect 'upstream/xray-rust/fuzz` is a method directory' "uncited catalogue"
sed -i.bak 's#crates/ferrox-core/src/vless.rs#crates/ferrox-core/src/missing.rs#' "$matrix"
out="$(FERROX_ROOT="$selftest" CHECK_SUPERSET_UPSTREAM=0 "$script" 2>&1)" && {
  echo "::error::self-test: a missing local reference still passes with upstream checks off"
  exit 1
}
if ! grep -q 'crates/ferrox-core/src/missing.rs` does not exist' <<<"$out"; then
  echo "::error::self-test: the local-reference mutation failed for the wrong reason: $out"
  exit 1
fi
sed -i.bak 's/| 156 | proxy | implemented |/| 156 | proxy | planned |/' \
    "$selftest/docs/matrix.md"
expect "docs/matrix.md row 156 is 'planned'" "planned matrix row"
sed -i.bak 's/| engine-api | engine | implemented |/| engine-api | engine | planned |/' \
    "$matrix"
expect "docs/method-superset.md row engine-api is 'planned'" \
    "planned engine row"
sed -i.bak 's/`filter`/`fragment`/' "$selftest/docs/matrix.md"
expect 'docs/matrix.md row 78 does not name `filter`' "missing filter"
sed -i.bak 's/`filter`/`fragment`/' "$selftest/docs/xray-parity.md"
expect 'docs/xray-parity.md finalmask row does not name `filter`' \
    "missing parity filter"
sed -i.bak 's/udphop/udp-hop/' "$matrix"
expect 'obfs-finalmask row does not name `udphop`' "missing finalmask type"
sed -i.bak 's/| implemented |/| maybe |/' "$matrix"
expect "state 'maybe' is not one of" "unknown state"
sed -i.bak 's/| probe-page |/| probe |/' "$matrix"
expect "no matrix row is named for it" "renamed row"
printf '%s\n' 'check-method-superset: self-test passed (nine mutations refused)'

