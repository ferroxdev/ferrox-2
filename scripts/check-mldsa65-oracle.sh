#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
(cd scripts/mldsa65-oracle && go run . > "$out")
diff -u scripts/mldsa65-oracle/expected.txt "$out"
