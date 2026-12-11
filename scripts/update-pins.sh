#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

pins_file="upstream/pins.toml"
open_pr=0
selftest=0
case "${1:-}" in
  --pr) open_pr=1 ;;
  --selftest) selftest=1 ;;
esac

remote_tip() {
  case "$1" in
    -*) return 1 ;;
  esac
  [[ "$1" =~ ^[A-Za-z][A-Za-z0-9+.-]*:: ]] && return 1
  git ls-remote -- "$1" "refs/heads/$2" 2>/dev/null | cut -f1 || true
}

foreign_staged() {
  git diff --cached --name-only | grep -vxF "$pins_file" | grep -q .
}

selftest() {
  local root src tip marker bad
  root="$(mktemp -d)"
  src="$root/src"
  git init --quiet "$src"
  git -C "$src" config user.email selftest@ferrox.invalid
  git -C "$src" config user.name selftest
  echo one >"$src/file.txt"
  git -C "$src" add file.txt
  git -C "$src" commit --quiet -m one
  git -C "$src" branch -M main
  tip="$(git -C "$src" rev-parse HEAD)"
  if [[ "$(remote_tip "$src" main)" != "$tip" ]]; then
    rm -rf "$root"
    echo "::error::self-test: a local repo did not resolve"
    return 1
  fi
  marker="$root/injected"
  bad="--upload-pack=sh -c 'touch $marker'"
  if [[ -n "$(remote_tip "$bad" main)" ]] || [[ -e "$marker" ]]; then
    rm -rf "$root"
    echo "::error::self-test: a repo that reads as a git option was executed"
    return 1
  fi
  bad="ext::sh -c 'touch $marker'"
  if [[ -n "$(remote_tip "$bad" main)" ]] || [[ -e "$marker" ]]; then
    rm -rf "$root"
    echo "::error::self-test: the ext transport was executed"
    return 1
  fi
  echo other >"$src/other.txt"
  if ! (cd "$src" && git add other.txt && pins_file=file.txt foreign_staged); then
    rm -rf "$root"
    echo "::error::self-test: an unrelated staged file was not detected"
    return 1
  fi
  if (cd "$src" && git reset --quiet && pins_file=file.txt foreign_staged); then
    rm -rf "$root"
    echo "::error::self-test: a clean index was taken for foreign staged changes"
    return 1
  fi
  rm -rf "$root"
  echo "ok: self-test — update-pins never lets a repo string become a git option or transport command"
}

if [[ "$selftest" -eq 1 ]]; then
  selftest
  exit $?
fi

if [[ ! -f "$pins_file" ]]; then
  echo "::error::$pins_file not found"
  exit 1
fi

entries=()
while IFS= read -r line; do
  [[ -n "$line" ]] && entries+=("$line")
done < <(awk '
  /^\[sources\./ {
    if (name != "") print name "\t" repo "\t" branch
    name = $0; sub(/^\[sources\./, "", name); sub(/\]$/, "", name); repo=""; branch=""; next
  }
  /^repo[[:space:]]*=/ { repo = $0; sub(/^[^=]*=[[:space:]]*"/, "", repo); sub(/"[[:space:]]*$/, "", repo); next }
  /^default_branch[[:space:]]*=/ { branch = $0; sub(/^[^=]*=[[:space:]]*"/, "", branch); sub(/"[[:space:]]*$/, "", branch); next }
  /^$/ { if (name != "") print name "\t" repo "\t" branch; name = "" }
  END { if (name != "") print name "\t" repo "\t" branch }
' "$pins_file")

if [[ "${#entries[@]}" -eq 0 ]]; then
  echo "::error::parsed no [sources.*] entries from $pins_file"
  exit 1
fi

changed=0
for entry in "${entries[@]}"; do
  IFS=$'\t' read -r name repo branch <<< "$entry"

  if [[ -z "$branch" ]]; then
    echo "::warning::$name has no default_branch; leaving it alone"
    continue
  fi

  tip="$(remote_tip "$repo" "$branch")"
  if [[ -z "$tip" ]]; then
    echo "::warning::$name: could not read refs/heads/$branch from $repo; leaving it alone"
    continue
  fi
  if [[ ! "$tip" =~ ^[0-9a-f]{40}$ ]]; then
    echo "::warning::$name: tip '$tip' is not a full commit id; leaving it alone"
    continue
  fi

  old="$(awk -v want="$name" '
    /^\[sources\./ { cur = $0; sub(/^\[sources\./, "", cur); sub(/\]$/, "", cur) }
    cur == want && /^rev[[:space:]]*=/ { v = $0; sub(/^[^=]*=[[:space:]]*"/, "", v); sub(/"[[:space:]]*$/, "", v); print v; exit }
  ' "$pins_file")"

  if [[ "$old" == "$tip" ]]; then
    echo "unchanged: $name $tip"
    continue
  fi

  echo "bump: $name ${old:-<none>} -> $tip"

  tmpfile="$(mktemp "${pins_file}.tmp.XXXXXX")" || break
  awk -v want="$name" -v tip="$tip" '
    /^\[sources\./ { cur = $0; sub(/^\[sources\./, "", cur); sub(/\]$/, "", cur) }
    cur == want && /^rev[[:space:]]*=/ && !done { print "rev           = \"" tip "\""; done = 1; next }
    { print }
  ' "$pins_file" > "$tmpfile"
  mv "$tmpfile" "$pins_file"
  changed=$((changed + 1))
done

if [[ "$changed" -eq 0 ]]; then
  echo "all pins already current"
  exit 0
fi

echo
git --no-pager diff -- "$pins_file"

if ! git diff --quiet -- "$pins_file"; then
  echo
  echo "Pins changed. The benchmark table must be regenerated on this commit before"
  echo "any number produced against the new pins is quoted."
fi

if [[ "$open_pr" -eq 1 ]]; then
  if foreign_staged; then
    echo "::error::--pr refuses to commit unrelated staged changes; unstage them and rerun"
    exit 1
  fi
  if ! command -v gh >/dev/null 2>&1; then
    echo "::error::--pr given but gh is not installed; the change is left unstaged"
    exit 1
  fi
  git checkout -b "chore/pins-$(date -u +%Y%m%d)"
  git add "$pins_file"
  git commit -q -m "chore(upstream): refresh pinned commits

Changes what every comparison in this project is measured against, so it is
kept reviewable on its own. Regenerate the benchmark table on this commit
before quoting any number that depends on it."
  git push -q --set-upstream origin HEAD
  gh pr create --fill --title "chore(upstream): refresh pinned commits" \
    --body "Automated by scripts/update-pins.sh. Regenerates the benchmark table; see upstream/pins.toml."
fi