#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

status=0

note() { printf '::error::%s\n' "$1"; status=1; }

allow_list="$(sed -n '/^\[licenses\]/,/^\[/p' deny.toml | sed -n 's/^  "\(.*\)",\{0,1\}$/\1/p')"

if [[ -z "$allow_list" ]]; then
  note "deny.toml's [licenses].allow is empty or unreadable, so this check would pass on nothing"
fi

banned_names="$(sed -n '/^\[bans\]/,/^\[/p' deny.toml \
  | sed -n 's/.*{ name = "\([^"]*\)".*/\1/p')"
if [[ -z "$banned_names" ]]; then
  note "deny.toml's [bans].deny is empty or unreadable, so no package ban is checked"
fi

metadata=""
if metadata="$(cargo metadata --offline --format-version 1 --all-features 2>/dev/null)"; then
  :
elif metadata="$(cargo metadata --format-version 1 --all-features 2>/dev/null)"; then
  :
else
  note "cargo metadata could not read the graph, so no licence was checked; run \`cargo fetch\` and try again"
  metadata=""
fi

policy_check="$(mktemp "${TMPDIR:-/tmp}/ferrox-licences.XXXXXX")"
policy_async="$(mktemp "${TMPDIR:-/tmp}/ferrox-async.XXXXXX")"
trap 'rm -f "$policy_check" "$policy_async"' EXIT
cat >"$policy_check" <<'PY'
import json, os, re, sys

selftest = sys.argv[1:2] == ["--selftest"]
allow = {line.strip().lower() for line in sys.argv[2 if selftest else 1].splitlines() if line.strip()}
banned = {
    line.strip().lower()
    for line in os.environ.get("FERROX_BANNED", "").splitlines()
    if line.strip()
}

class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.at = 0

    def peek(self):
        return self.tokens[self.at] if self.at < len(self.tokens) else None

    def take(self, want=None):
        token = self.peek()
        if token is None or (want is not None and token.upper() != want):
            raise ValueError(f"expected {want or 'a licence id'}, found {token or 'end'}")
        self.at += 1
        return token

    def atom(self):
        token = self.take()
        if token == "(":
            value = self.disjunction()
            self.take(")")
            return value
        if token.upper() in ("WITH", "AND", "OR", ")"):
            raise ValueError(f"expected a licence id, found {token}")
        if self.peek() is not None and self.peek().upper() == "WITH":
            self.take("WITH")
            exception = self.take()
            if exception.upper() in ("WITH", "AND", "OR", "(", ")"):
                raise ValueError(f"expected an exception id, found {exception}")
            token = f"{token} WITH {exception}"
        return token.lower() in allow

    def conjunction(self):
        value = self.atom()
        while self.peek() is not None and self.peek().upper() == "AND":
            self.take("AND")
            value = self.atom() and value
        return value

    def disjunction(self):
        value = self.conjunction()
        while self.peek() is not None and self.peek().upper() == "OR":
            self.take("OR")
            value = self.conjunction() or value
        return value

def allowed(expression):
    source = expression.replace("/", " OR ")
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+", source)
    leftover = re.sub(r"\(|\)|[A-Za-z0-9.+-]+", " ", source)
    if leftover.strip():
        raise ValueError(f"unsupported token `{leftover.strip()}`")
    parser = Parser(tokens)
    value = parser.disjunction()
    if parser.peek() is not None:
        raise ValueError(f"trailing token {parser.peek()}")
    return value

if selftest:
    cases = [
        ("MIT", True),
        ("LGPL-2.1-or-later", False),
        ("MIT OR LGPL-2.1-or-later", True),
        ("MIT AND LGPL-2.1-or-later", False),
        ("(MIT OR Apache-2.0) AND BSD-3-Clause", True),
        ("Apache-2.0 WITH LLVM-exception", True),
        ("GPL-3.0-no! OR MIT", "error"),
        ("MIT OR )", "error"),
        ("MIT OR AND", "error"),
        ("MIT WITH OR", "error"),
        ("MIT$", "error"),
    ]
    failed = False
    for expression, want in cases:
        try:
            passed = allowed(expression)
        except ValueError:
            passed = "error"
        if passed != want:
            print(f"::error::selftest: `{expression}` returned {passed}, wanted {want}")
            failed = True
    if failed:
        sys.exit(1)
    print("check-dependency-policy: selftest ok")
    sys.exit(0)

graph = json.load(sys.stdin)
expressions = sorted({p["license"] for p in graph["packages"] if p.get("license")})
failed = False
for package in graph["packages"]:
    name = package.get("name", "?")
    if name.lower() in banned:
        print(f"::error::{name} is banned by deny.toml [bans].deny")
        failed = True
    if package.get("license"):
        continue
    if package.get("license_file"):
        print(f"::error::{name} names only a license_file, so its licence cannot be validated")
    else:
        print(f"::error::{name} has no license or license_file")
    failed = True
for expression in expressions:
    try:
        passed = allowed(expression)
    except ValueError as error:
        print(f"::error::could not read licence expression `{expression}`: {error}")
        failed = True
        continue
    if not passed:
        print(f"::error::the graph carries `{expression}`, which names no licence `deny.toml` allows")
        failed = True

sys.exit(1 if failed else 0)
PY
FERROX_BANNED="$banned_names" python3 "$policy_check" --selftest "$allow_list" || status=1
if [[ "${1:-}" != "--selftest" && -n "$metadata" ]]; then
  if ! printf '%s' "$metadata" | FERROX_BANNED="$banned_names" python3 "$policy_check" "$allow_list"; then
    status=1
  fi
fi

cat >"$policy_async" <<'PY'
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

selftest = sys.argv[1:2] == ["--selftest"]
root = Path(os.environ.get("FERROX_ROOT", "."))
banned = {
    line.strip().lower()
    for line in os.environ.get("FERROX_BANNED", "").splitlines()
    if line.strip()
}
runtime_name = "tok" + "io"
runtime_prefix = runtime_name + "-"
other_runtimes = ("async-std", "smol")
SOURCE_SUFFIXES = {".rs", ".py", ".sh", ".yml", ".yaml", ".json", ".toml"}


def forbidden_package(name):
    lowered = name.strip().lower()
    return (
        lowered == runtime_name
        or lowered.startswith(runtime_prefix)
        or any(lowered == item or lowered.startswith(item + "-") for item in other_runtimes)
    )


source_patterns = [
    ("async Rust fn/move", re.compile(r"\basync\s+(?:fn|move)\b")),
    ("async Rust block", re.compile(r"\basync\s*\{")),
    ("async Rust await", re.compile(r"\.\s*await\b")),
    ("tokio path", re.compile(r"\b" + re.escape(runtime_name) + r"\s*::")),
    ("tokio attribute", re.compile(r"#\s*\[\s*" + re.escape(runtime_name) + r"\b")),
    ("tokio import", re.compile(r"\buse\s+" + re.escape(runtime_name) + r"\b")),
    ("tokio extern crate", re.compile(r"\bextern\s+crate\s+" + re.escape(runtime_name) + r"\b")),
    ("tokio dependency", re.compile(r"\b" + re.escape(runtime_name) + r"\s*=")),
]


def package_issues(path, text):
    # js-sys's tokio edge is cfg(all(target_os = "emscripten", wasm_bindgen_unstable_tokio)) only.
    packages = []
    dependents = {}
    current = None
    in_deps = False
    for number, line in enumerate(text.splitlines(), 1):
        match = re.match(r'^name = "([^"]+)"\s*$', line)
        if match:
            current = {"name": match.group(1), "line": number, "deps": []}
            packages.append(current)
            in_deps = False
            continue
        if current is None:
            continue
        if line.startswith("dependencies = ["):
            in_deps = True
            continue
        if in_deps:
            if line.startswith("]"):
                in_deps = False
                continue
            dep = re.match(r'^ *"([^"]+)"', line)
            if dep:
                current["deps"].append(dep.group(1).split()[0])
    for package in packages:
        for dep in package["deps"]:
            dependents.setdefault(dep, set()).add(package["name"])
    issues = []
    for package in packages:
        name = package["name"]
        number = package["line"]
        emscripten_only = (
            name == runtime_name
            and dependents.get(name) == {"js-sys"}
            and dependents.get("js-sys", set()) <= {"getrandom", "wasm-bindgen"}
        )
        if forbidden_package(name) and not emscripten_only:
            issues.append(f"{path}:{number}: forbidden async runtime package `{name}`")
        elif name.lower() in banned and not emscripten_only:
            issues.append(f"{path}:{number}: banned package `{name}` from deny.toml")
    return issues


def manifest_issues(path, text):
    try:
        data = tomllib.loads(text)
    except Exception as error:
        return [f"{path}: could not parse Cargo manifest: {error}"]
    issues = []

    def check_entry(where, key, spec):
        names = {key}
        if isinstance(spec, dict) and isinstance(spec.get("package"), str):
            names.add(spec["package"])
        for name in sorted(names):
            if forbidden_package(name):
                issues.append(f"{path}:{where}.{key}: forbidden async runtime package `{name}`")
            elif name.lower() in banned:
                issues.append(f"{path}:{where}.{key}: banned package `{name}` from deny.toml")

    def walk(node, where=""):
        if not isinstance(node, dict):
            return
        for key, value in node.items():
            if key in ("dependencies", "dev-dependencies", "build-dependencies") and isinstance(value, dict):
                for dep_name, spec in value.items():
                    check_entry(where + key, dep_name, spec)
            elif key in ("patch", "replace") and isinstance(value, dict):
                for registry, deps in value.items():
                    if isinstance(deps, dict):
                        for dep_name, spec in deps.items():
                            check_entry(where + key + "." + registry, dep_name, spec)
            else:
                walk(value, where + key + ".")

    walk(data)
    return issues


def source_issues(path, text):
    issues = []
    for number, line in enumerate(text.splitlines(), 1):
        for label, pattern in source_patterns:
            if pattern.search(line):
                issues.append(f"{path}:{number}: forbidden {label}: {line.strip()[:160]}")
    return issues


def selftest_checks():
    good_packages = ["bytes", "futures-core", "async-lock", "polling"]
    bad_packages = [runtime_name, runtime_name + "-rustls", runtime_name + "-macros", "async-std", "smol"]
    for name in good_packages:
        if forbidden_package(name):
            return f"benign package {name!r} was refused"
    for name in bad_packages:
        if not forbidden_package(name):
            return f"forbidden package {name!r} was accepted"
    tok = runtime_name
    bad_cases = [
        ("async Rust fn/move", "async " + "fn main() {}"),
        ("async Rust fn/move", "async " + "move {}"),
        ("async Rust block", "async " + "{ 42 }"),
        ("async Rust await", "let value = f()." + "await;"),
        ("tokio path", "use " + tok + "::sync::Mutex;"),
        ("tokio attribute", "#[" + tok + "::main]"),
        ("tokio import", "use " + tok + ";"),
        ("tokio extern crate", "extern crate " + tok + ";"),
        ("tokio dependency", tok + " = \"1\""),
    ]
    if {label for label, _pattern in source_patterns} != {label for label, _case in bad_cases}:
        return "selftest cases do not cover every source pattern"
    for label, case in bad_cases:
        issues = source_issues("sample.rs", case)
        if not any(label in item for item in issues):
            return f"source scan missed forbidden form {label!r}"
    benign_source = "\n".join(
        [
            "fn awaits_head() {}",
            "let _ = self.await_drained(seq);",
            "let pattern = r\"async\\s+fn\";",
            "// no async runtime and no tokio dependency here",
            "let _ = bytes;",
        ]
    )
    leaks = source_issues("sample.rs", benign_source)
    if leaks:
        return f"source scan refused benign code: {leaks[0]}"
    bad_manifest = "[dependencies]\n" + runtime_name + " = \"1\"\n"
    if not manifest_issues("Cargo.toml", bad_manifest):
        return "manifest scan accepted a forbidden dependency"
    bad_lock = '[[package]]\nname = "' + runtime_name + '"\nversion = "1.0.0"\n'
    if not package_issues("Cargo.lock", bad_lock):
        return "lock scan accepted a forbidden package"

    def lock_block(name, deps):
        lines = ["[[package]]", f'name = "{name}"', 'version = "1.0.0"']
        if deps:
            lines.append("dependencies = [")
            lines += [f' "{dep}",' for dep in deps]
            lines.append("]")
        return "\n".join(lines) + "\n"

    good_lock = (
        lock_block("getrandom", ["js-sys"])
        + lock_block("js-sys", [runtime_name, "wasm-bindgen"])
        + lock_block("wasm-bindgen", [])
        + lock_block(runtime_name, ["pin-project-lite"])
    )
    if package_issues("Cargo.lock", good_lock):
        return "lock scan refused the emscripten-only js-sys edge"
    bad_lock_with_app = lock_block("ferrox-app", [runtime_name]) + lock_block(runtime_name, [])
    if not package_issues("Cargo.lock", bad_lock_with_app):
        return "lock scan accepted a workspace edge to a forbidden package"
    return None


failure = selftest_checks()
if failure:
    print(f"::error::async policy selftest: {failure}")
    sys.exit(1)
if selftest:
    print("check-dependency-policy: async selftest ok")
    sys.exit(0)

try:
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
except (OSError, subprocess.CalledProcessError) as error:
    print(f"::error::could not list tracked files for the async policy: {error}")
    sys.exit(1)

failed = False
for relative in sorted(set(listed)):
    if relative.startswith(("docs/", "upstream/", "target/")) or relative.endswith(".md"):
        continue
    path = root / relative
    if not path.is_file():
        continue
    if path.name == "Cargo.lock":
        issues = package_issues(relative, path.read_text(encoding="utf-8", errors="replace"))
    elif path.name == "Cargo.toml":
        issues = manifest_issues(relative, path.read_text(encoding="utf-8", errors="replace"))
    elif path.suffix in SOURCE_SUFFIXES:
        raw = path.read_bytes()
        if b"\x00" in raw:
            continue
        issues = source_issues(relative, raw.decode("utf-8", errors="replace"))
    else:
        continue
    for issue in issues:
        print(f"::error::{issue}")
        failed = True
sys.exit(1 if failed else 0)
PY
FERROX_BANNED="$banned_names" FERROX_ROOT="$PWD" python3 "$policy_async" --selftest || status=1
if [[ "${1:-}" != "--selftest" ]]; then
  FERROX_BANNED="$banned_names" FERROX_ROOT="$PWD" python3 "$policy_async" || status=1
fi

if grep -E '^source = "git\+' Cargo.lock >/dev/null; then
  grep -E '^source = "git\+' Cargo.lock | sort -u | while read -r _ line; do
    note "$line is not crates.io; deny.toml's [sources] allows no git source"
  done || true
  status=1
fi

allowed_registry="$(sed -n '/^\[sources\]/,/^\[/p' deny.toml \
  | sed -n 's/^allow-registry[[:space:]]*=[[:space:]]*\[\(.*\)\][[:space:]]*$/\1/p' \
  | tr ',' '\n' \
  | sed -n 's/^[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p')"
if [[ -z "$allowed_registry" ]]; then
  note "deny.toml's [sources].allow-registry is empty or unreadable, so every registry source is rejected"
fi
bad_registry="$(awk -v allowed="$allowed_registry" '
  function norm(value) { sub(/\/$/, "", value); return value }
  BEGIN {
    count = split(allowed, line, "\n")
    for (i = 1; i <= count; i++) if (line[i] != "") ok[norm(line[i])] = 1
  }
  /^source = "(registry|sparse)\+/ {
    source = $0
    sub(/^source = "(registry|sparse)\+/, "", source)
    sub(/"$/, "", source)
    if (!(norm(source) in ok)) print $0
  }
' Cargo.lock)"
if [[ -n "$bad_registry" ]]; then
  printf '%s\n' "$bad_registry" | sort -u | while read -r line; do
    note "$line is not the crates.io registry; deny.toml's [sources] allows no other"
  done
  status=1
fi

while IFS= read -r banned; do
  [[ -n "$banned" ]] || continue
  hits="$(grep -rnE "^[[:space:]]*['\"]?(${banned})['\"]?[[:space:]]*=|\[[^]]*dependencies\.['\"]?${banned}['\"]?\]|package[[:space:]]*=[[:space:]]*['\"]${banned}['\"]" --include='Cargo.toml' crates Cargo.toml 2>/dev/null || true)"
  if [[ -n "$hits" ]]; then
    note "\`${banned}\` is a banned package name in deny.toml [bans].deny"
    printf '%s\n' "$hits"
  fi
done <<<"$banned_names"

exit "$status"
