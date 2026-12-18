#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - "$@" <<'PY'
import pathlib, re, sys, tomllib

ROOT = pathlib.Path('.')
SKIP = {'.git', 'target', 'upstream', 'node_modules', 'vpn-client'}

BANNED_CRATE = re.compile(
    r'^(?:tokio|tokio[-_].*|futures[-_](?:util|executor|channel|macro|lite|task)|'
    r'futures|async[-_].*|smol|hyper(?:[-_].*)?|reqwest(?:[-_].*)?|mio|pollster|'
    r'kameo(?:[-_].*)?|rtnetlink)$'
)
BANNED_TOKEN = re.compile(
    r'\b(?:async|await|tokio|futures|async_std|smol|hyper|reqwest)\b'
)

def files(pattern):
    for path in ROOT.rglob(pattern):
        if any(part in SKIP for part in path.parts):
            continue
        yield path

def strip_rust(text):
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == '/' and i + 1 < n and text[i + 1] == '/':
            i += 2
            while i < n and text[i] != '\n':
                i += 1
            out.append('\n')
            continue
        if c == '/' and i + 1 < n and text[i + 1] == '*':
            depth = 1
            i += 2
            while i < n and depth:
                if text.startswith('/*', i):
                    depth += 1
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    if text[i] == '\n':
                        out.append('\n')
                    i += 1
            out.append(' ')
            continue
        raw = False
        prefix = 0
        if c in 'bcr' and i + 1 < n:
            j = i + 1
            if c in 'bc' and text[j] == 'r':
                prefix = 2
            elif c == 'r':
                prefix = 1
            if prefix:
                k = j if c != 'r' else i + 1
                hashes = 0
                while k + hashes < n and text[k + hashes] == '#':
                    hashes += 1
                if k + hashes < n and text[k + hashes] == '"':
                    end = '"' + '#' * hashes
                    start = k + hashes + 1
                    found = text.find(end, start)
                    if found >= 0:
                        out.append(' ')
                        out.append('\n' * text.count('\n', i, found + len(end)))
                        i = found + len(end)
                        continue
        if c == 'r' and i + 1 < n and text[i + 1] == '"':
            end = text.find('"', i + 2)
            if end >= 0:
                out.append(' ')
                i = end + 1
                continue
        if c in 'bc' and i + 1 < n and text[i + 1] == '"':
            start = i + 2
        elif c == '"':
            start = i + 1
        else:
            if c == "'":
                # A character literal closes on this line; a lifetime does not.
                end = i + 1
                if end < n and text[end] == '\\':
                    end = min(n, i + 3)
                if end < n and text[end] == "'":
                    out.append(' ')
                    i = end + 1
                    continue
            out.append(c)
            i += 1
            continue
        j = start
        while j < n:
            if text[j] == '\\':
                j += 2
                continue
            if text[j] == '"':
                break
            j += 1
        out.append(' ')
        out.append('\n' * text.count('\n', i, min(j + 1, n)))
        i = min(j + 1, n)
    return ''.join(out)

def scan_source(text):
    hits = []
    for number, line in enumerate(strip_rust(text).splitlines(), 1):
        for match in BANNED_TOKEN.finditer(line):
            hits.append((number, match.group(0)))
    return hits

def banned_dep(name):
    return bool(BANNED_CRATE.match(name.lower()))

def scan_manifest(path):
    data = tomllib.loads(path.read_text())
    bad = []
    def walk(table, prefix=''):
        if not isinstance(table, dict):
            return
        for key, value in table.items():
            if key in ('dependencies', 'dev-dependencies', 'build-dependencies'):
                if isinstance(value, dict):
                    for dep in value:
                        if banned_dep(dep):
                            bad.append((dep, prefix + key))
            elif isinstance(value, dict):
                walk(value, prefix + key + '.')
    walk(data)
    return bad

def scan_lock(path):
    data = tomllib.loads(path.read_text())
    return [p.get('name', '?') for p in data.get('package', []) if banned_dep(p.get('name', ''))]

selftest = sys.argv[1:] == ['--selftest']
if selftest:
    assert scan_source('async fn f() {}\n')
    assert scan_source('fn f() { x.await; }\n')
    assert scan_source('use tokio::runtime::Runtime;\n')
    assert not scan_source('fn awaits_head() -> bool { true }\nlet await_timeout = 1;\n')
    assert not scan_source('// async fn ignored() {}\nlet s = "async .await tokio";\n')
    assert not scan_source('let s = r#"async fn raw"#;\n')
    assert banned_dep('tokio') and banned_dep('tokio-util') and banned_dep('async-std')
    assert banned_dep('futures-util') and banned_dep('hyper-util') and banned_dep('pollster')
    assert not banned_dep('smoltcp') and not banned_dep('socket2')
    print('check-sync-only: selftest ok')
    sys.exit(0)

failed = False
for path in files('*.rs'):
    for number, token in scan_source(path.read_text()):
        print(f'::error::{path}:{number}: async construct `{token}` is illegal; write a synchronous implementation')
        failed = True

for path in files('Cargo.toml'):
    for dep, section in scan_manifest(path):
        print(f'::error::{path}: async dependency `{dep}` in {section} is illegal')
        failed = True

for path in files('Cargo.lock'):
    for name in scan_lock(path):
        print(f'::error::{path}: async package `{name}` is in the dependency graph')
        failed = True

if failed:
    sys.exit(1)
print('check-sync-only: no async source or dependency remains')
PY
