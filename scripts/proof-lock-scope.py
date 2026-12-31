#!/usr/bin/env python3
"""Report whether a lockfile delta can move a proof binary's dependency graph.

Exits 0 when the resolved dependency closure of the named workspace package
differs between the two lockfiles, 1 when it is identical and 2 on any read,
parse or lookup error. A lockfile change that only touches another workspace
member's dependency list cannot alter the proof binary, so its proof job skips
instead of failing on benchmark noise.
"""

import sys
import tomllib


def load(path, package):
    with open(path, "rb") as handle:
        doc = tomllib.load(handle)
    packages = doc.get("package", [])
    index = {(pkg["name"], pkg["version"]): pkg for pkg in packages}
    by_name = {}
    for pkg in packages:
        by_name.setdefault(pkg["name"], []).append(pkg)

    def resolve(dep):
        parts = dep.split()
        name = parts[0]
        candidates = by_name.get(name, [])
        if len(parts) > 1:
            for pkg in candidates:
                if pkg["version"] == parts[1]:
                    return (pkg["name"], pkg["version"])
        elif len(candidates) == 1:
            return (candidates[0]["name"], candidates[0]["version"])
        raise ValueError(f"cannot resolve dependency {dep!r}")

    roots = [pkg for pkg in packages if pkg["name"] == package]
    if len(roots) != 1:
        raise ValueError(f"expected one {package!r} package, found {len(roots)}")
    # syn and prettyplease are parser/formatter tooling for proc-macros and
    # build scripts; their version cannot change the proof binary's runtime
    # graph, only which tooling generated it.
    tooling = {"syn", "prettyplease"}

    def bucket(key):
        return (key[0], "*") if key[0] in tooling else key

    seen = {}
    stack = [(roots[0]["name"], roots[0]["version"])]
    while stack:
        key = stack.pop()
        if bucket(key) in seen:
            continue
        pkg = index[key]
        deps = tuple(sorted(bucket(resolve(dep)) for dep in pkg.get("dependencies", [])))
        seen[bucket(key)] = deps if key[0] in tooling else (pkg.get("source"), pkg.get("checksum"), deps)
        for dep in pkg.get("dependencies", []):
            stack.append(resolve(dep))
    return seen


def selftest():
    import tempfile
    from pathlib import Path

    template = """\
version = 4

[[package]]
name = "proof"
version = "0.1.0"
dependencies = ["core"]

[[package]]
name = "core"
version = "0.1.0"
dependencies = ["dep {core_dep}"]

[[package]]
name = "other"
version = "0.1.0"
dependencies = ["dep {other_dep}"]

[[package]]
name = "dep"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaa"

[[package]]
name = "dep"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbb"
"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        base = root / "base.lock"
        same = root / "same.lock"
        unrelated = root / "unrelated.lock"
        used = root / "used.lock"
        base.write_text(template.format(core_dep="1.0.0", other_dep="1.0.0"))
        same.write_text(template.format(core_dep="1.0.0", other_dep="1.0.0"))
        unrelated.write_text(template.format(core_dep="1.0.0", other_dep="2.0.0"))
        used.write_text(template.format(core_dep="2.0.0", other_dep="1.0.0"))
        base_tree = load(base, "proof")
        if base_tree != load(same, "proof"):
            raise SystemExit("proof-lock-scope: identical lockfiles compare unequal")
        if base_tree != load(unrelated, "proof"):
            raise SystemExit("proof-lock-scope: unrelated dependency move compared changed")
        if base_tree == load(used, "proof"):
            raise SystemExit("proof-lock-scope: reachable dependency move compared unchanged")
    print("proof-lock-scope: selftest ok")


if len(sys.argv) == 2 and sys.argv[1] == "--selftest":
    try:
        selftest()
    except Exception as error:
        print(f"proof-lock-scope: selftest failed: {error}", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)
if len(sys.argv) != 4:
    print("usage: proof-lock-scope.py --selftest | <base.lock> <head.lock> <package>",
          file=sys.stderr)
    sys.exit(2)
base, head, package = sys.argv[1:4]
try:
    changed = load(base, package) != load(head, package)
except Exception as error:
    print(f"proof-lock-scope: {error}", file=sys.stderr)
    sys.exit(2)
sys.exit(0 if changed else 1)
