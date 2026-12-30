#!/usr/bin/env bash
# The scope plan is a claim about what each change has to be measured against, so
# it is checked two ways: the planner's own fixtures, and every declaration in
# docs/function against the tree, the matrix and the pins it names.
set -euo pipefail

cd "$(dirname "$0")/.."

python3 scripts/ci-scope.py selftest
python3 scripts/ci-scope.py check

if git grep -n -E 'github\.event\.pull_request\.base\.sha' -- .github/workflows; then
  echo "::error::workflows must diff against the merge base commit HEAD^1, not the stale pull_request.base.sha" >&2
  exit 1
fi

if ! grep -Fq "    if: needs.plan.outputs.rust == 'true' && (contains(needs.plan.outputs.methods, 'shadowquic') || needs.plan.outputs.wide == 'true')" .github/workflows/ci.yml; then
  echo "::error::ci.yml must gate ShadowQUIC proof on rust and its own method or a wide plan" >&2
  exit 1
fi
