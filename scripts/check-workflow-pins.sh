#!/usr/bin/env bash
# Every third-party action ref in a workflow must be a full commit SHA: a tag
# or branch can be repointed by its owner between runs, and these jobs build
# release binaries and hold signing secrets.
set -euo pipefail

cd "$(dirname "$0")/.."

fail=0
while IFS= read -r line; do
  ref="${line##*@}"
  ref="${ref%%[[:space:]]*}"
  if [[ ! $ref =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::workflow action not pinned to a full commit SHA: $line" >&2
    fail=1
  fi
done < <(find .github/workflows .github/actions -type f \( -name '*.yml' -o -name '*.yaml' \) \
  -exec grep -hE '^[[:space:]]*(- )?uses:[[:space:]]*[A-Za-z0-9]' {} +)

exit "$fail"
