#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
  echo "usage: fetch-upstream.sh [--only name[,name...]] [--replace] [--selftest]" >&2
  exit 2
}

only_list=""
replace=0
selftest=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --only) [[ $# -ge 2 ]] || usage; only_list="$2"; shift 2 ;;
    --replace) replace=1; shift ;;
    --selftest) selftest=1; shift ;;
    -h | --help) usage ;;
    *) echo "::error::unknown argument $1" >&2; usage ;;
  esac
done

pins_file="upstream/pins.toml"
manifest="upstream/manifest.toml"

# One line per [sources.*] entry: name, repo, rev, the first name pinning the same
# repo at the same rev, and the fallback. Two pins on one commit are two identities
# to read and one checkout to hold, so the first owns the clone and the rest link.
parse_pins() {
  awk '
    function emit() {
      if (name == "") return
      key = repo SUBSEP rev
      if (!(key in first)) first[key] = name
      print name "\t" repo "\t" rev "\t" first[key] "\t" fallback
      name = ""
    }
    /^\[sources\./ {
      emit()
      name = $0
      sub(/^\[sources\./, "", name)
      sub(/\]$/, "", name)
      repo = ""; rev = ""; fallback = ""
      next
    }
    /^repo[[:space:]]*=/ {
      repo = $0; sub(/^[^=]*=[[:space:]]*"/, "", repo); sub(/"[[:space:]]*$/, "", repo); next
    }
    /^fallback_repo[[:space:]]*=/ {
      fallback = $0; sub(/^[^=]*=[[:space:]]*"/, "", fallback); sub(/"[[:space:]]*$/, "", fallback); next
    }
    /^rev[[:space:]]*=/ {
      rev = $0; sub(/^[^=]*=[[:space:]]*"/, "", rev); sub(/"[[:space:]]*$/, "", rev); next
    }
    END { emit() }
  ' "$1"
}

tmp="$(mktemp -d)"
root=""
manifest_tmp=""
trap 'rm -rf "$tmp"; rm -f "$manifest_tmp"; [[ -z "$root" ]] || rm -rf "$root"' EXIT

valid_name() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]
}

valid_repo() {
  [[ -n "$1" && "$1" != -* && "$1" != *$'\n'* ]] || return 1
  [[ "$1" =~ ^[A-Za-z][A-Za-z0-9+.-]*:: ]] && return 1
  return 0
}

valid_rev() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]]
}

preflight() {
  local name repo rev primary fallback dup
  dup="$(printf '%s\n' "$plan" | cut -f1 | sort | uniq -d)"
  if [[ -n "$dup" ]]; then
    echo "::error::duplicate [sources.*] entries in pins: $dup"
    return 1
  fi
  while IFS=$'\t' read -r name repo rev primary fallback; do
    [[ -n "$name" ]] || continue
    valid_name "$name" || {
      echo "::error::$name is not a safe upstream source name"
      return 1
    }
    valid_repo "$repo" || {
      echo "::error::$name has a repo that is not a safe URL or path"
      return 1
    }
    valid_rev "$rev" || {
      echo "::error::$name is pinned to $rev, not a full commit id"
      return 1
    }
    if [[ -n "$fallback" ]]; then
      valid_repo "$fallback" || {
        echo "::error::$name has a fallback repo that is not a safe URL or path"
        return 1
      }
    fi
  done <<<"$plan"
}

fetch_one() {
  local name="$1" repo="$2" rev="$3" fallback="$4"
  local log="$tmp/$name.log" verdict="$tmp/$name.verdict"
  {
    if [[ -z "$repo" || -z "$rev" ]]; then
      echo "::error::$name is missing repo or rev; pin it before fetching"
      echo BAD >"$verdict"
      return 1
    fi

    local dir="upstream/$name" fetched_from link=""
    if [[ -L "$dir" ]]; then
      link="$(readlink "$dir")"
    fi
    fetched_from="cached (already at pin)"
    # A relative link is this script's own alias, which the name that owns a
    # checkout may not read through; an absolute one is scripts/new-worktree.sh's
    # pointer into another tree's copy, and re-cloning it is the waste to avoid.
    if [[ -e "$dir/.git" && ( -z "$link" || "$link" = /* ) ]] &&
      [[ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" == "$rev" ]]; then
      echo "ok: $name already at $rev"
    else
      # The alias path refuses a dirty clone; a primary that drifted off its pin is
      # the same loss waiting to happen, and only this branch reaches for rm.
      # --replace is the artifact handoff saying its trees are disposable.
      if [[ "$replace" == "0" && ! -L "$dir" ]] && [[ -e "$dir/.git" ]] &&
        [[ -n "$(git -C "$dir" status --porcelain 2>/dev/null)" ]]; then
        echo "::error::$name holds uncommitted reading notes; moving it to $rev would discard them"
        echo BAD >"$verdict"
        return 1
      fi
      if [[ "$replace" == "0" && ! -L "$dir" && -e "$dir" && ! -e "$dir/.git" ]]; then
        echo "::error::$name is not a checkout; refusing to delete it without --replace"
        echo BAD >"$verdict"
        return 1
      fi
      rm -rf "$dir"
      git init --quiet "$dir"
      fetched_from=""
      local candidate
      for candidate in "$repo" "$fallback"; do
        [[ -n "$candidate" ]] || continue
        git -C "$dir" remote add origin "$candidate" 2>/dev/null || git -C "$dir" remote set-url origin "$candidate"
        if git -C "$dir" fetch --quiet --no-tags --depth 1 origin "$rev"; then
          fetched_from="$candidate"
          break
        fi
      done
      if [[ -z "$fetched_from" ]]; then
        echo "::error::$name rev $rev resolves nowhere (tried primary and fallback)"
        echo BAD >"$verdict"
        return 1
      fi
      git -C "$dir" checkout --quiet -B pinned FETCH_HEAD
      echo "fetched: $name at $rev from $fetched_from"
    fi

    local head
    head="$(git -C "$dir" rev-parse HEAD)"
    if [[ "$head" != "$rev" ]]; then
      echo "::error::$name holds $head, not its pin $rev"
      echo BAD >"$verdict"
      return 1
    fi

    {
      echo ""
      echo "[checkout.$name]"
      echo "repo = \"$repo\""
      echo "rev  = \"$rev\""
      echo "fetched_from = \"$fetched_from\""
    } >"$tmp/$name.stanza"
    echo GOOD >"$verdict"
  } >"$log" 2>&1
}

# The alias reads the primary's checkout instead of cloning the same commit twice.
link_one() {
  local name="$1" repo="$2" rev="$3" primary="$4"
  local log="$tmp/$name.log" verdict="$tmp/$name.verdict"
  {
    local dir="upstream/$name" pdir="upstream/$primary"
    if [[ ! -e "$pdir/.git" ]]; then
      echo "::error::$name shares $primary, whose checkout is not in place at $rev"
      echo BAD >"$verdict"
      return 1
    fi

    # Same physical checkout on both sides of the pair, however many links a
    # worktree adds on the way to it.
    if [[ -L "$dir" ]] &&
      [[ "$(cd "$dir" 2>/dev/null && pwd -P)" == "$(cd "$pdir" 2>/dev/null && pwd -P)" ]]; then
      echo "ok: $name shares $pdir"
    else
      if [[ -e "$dir" && ! -L "$dir" ]]; then
        if [[ ! -e "$dir/.git" ]]; then
          echo "::error::$name is a directory that is not a pinned checkout; leaving it alone"
          echo BAD >"$verdict"
          return 1
        fi
        if [[ "$replace" == "0" ]] &&
          [[ -n "$(git -C "$dir" status --porcelain 2>/dev/null)" ]]; then
          echo "::error::$name holds uncommitted reading notes; sharing it would discard them"
          echo BAD >"$verdict"
          return 1
        fi
        echo "collapsed: $name was a second clone of $repo at ${rev:0:12}"
      fi
      rm -rf "$dir"
      ln -s "$primary" "$dir"
      echo "linked: $name -> $pdir"
    fi

    local head
    head="$(git -C "$dir" rev-parse HEAD 2>/dev/null)"
    if [[ "$head" != "$rev" ]]; then
      echo "::error::$name reaches ${head:-nothing} through $primary, not its pin $rev"
      echo BAD >"$verdict"
      return 1
    fi

    {
      echo ""
      echo "[checkout.$name]"
      echo "repo = \"$repo\""
      echo "rev  = \"$rev\""
      echo "shares = \"$primary\""
    } >"$tmp/$name.stanza"
    echo GOOD >"$verdict"
  } >"$log" 2>&1
}

primary_fallback() {
  awk -F'\t' -v n="$1" '$1 == n { print $5; exit }' <<<"$plan"
}

run_all() {
  plan="$(parse_pins "$pins_file")"
  if [[ -z "$plan" ]]; then
    echo "::error::no [sources.*] entries parsed from $pins_file"
    return 1
  fi
  preflight || return 1

  manifest_tmp="$(mktemp "${manifest}.part.XXXXXX")" || return 1
  {
    echo "# Derived artifact. Do not edit: rerun scripts/fetch-upstream.sh."
    echo "# Each entry is the exact commit the named checkout holds."
    echo "# A shares field names the checkout this pin reads instead of its own clone."
  } >"$manifest_tmp"

  local cores reclaim
  cores="$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  [[ "$cores" =~ ^[0-9]+$ && "$cores" -ge 1 ]] || cores=4
  reclaim="wait"
  if help wait 2>/dev/null | grep -q -- '-n'; then
    reclaim="wait -n"
  fi

  local name repo rev fallback primary
  local selected="" running=0
  while IFS=$'\t' read -r name repo rev primary fallback; do
    [[ -n "$name" ]] || continue
    if [[ -n "$only_list" ]] && [[ ",$only_list," != *",$name,"* ]]; then
      continue
    fi
    selected="$selected $name"
    if [[ "$name" != "$primary" ]]; then
      continue
    fi
    fetch_one "$name" "$repo" "$rev" "$fallback" &
    running=$((running + 1))
    if [[ "$running" -ge "$cores" ]]; then
      if [[ "$reclaim" == "wait -n" ]] && $reclaim 2>/dev/null; then
        running=$((running - 1))
      else
        wait
        running=0
      fi
    fi
  done <<<"$plan"
  wait

  # An alias whose primary this run never named still owes the one checkout:
  # fetch the primary on its behalf, then link. Never a second clone of one commit.
  while IFS=$'\t' read -r name repo rev primary fallback; do
    [[ -n "$name" ]] || continue
    if [[ -n "$only_list" ]] && [[ ",$only_list," != *",$name,"* ]]; then
      continue
    fi
    [[ "$name" != "$primary" ]] || continue
    case " $selected " in
      *" $primary "*) ;;
      *)
        selected="$selected $primary"
        fetch_one "$primary" "$repo" "$rev" "$(primary_fallback "$primary")" || true
        ;;
    esac
    link_one "$name" "$repo" "$rev" "$primary"
  done <<<"$plan"

  local fetched=0 status=0
  for name in $selected; do
    [[ -f "$tmp/$name.log" ]] && cat "$tmp/$name.log"
    if [[ ! -f "$tmp/$name.verdict" || "$(cat "$tmp/$name.verdict")" != "GOOD" ]]; then
      echo "::error::$name was not fetched; see above"
      status=1
      continue
    fi
    cat "$tmp/$name.stanza" >>"$manifest_tmp"
    fetched=$((fetched + 1))
  done

  if [[ "$fetched" -eq 0 ]]; then
    echo "::error::fetched nothing; refusing to write a manifest that reads as a complete account"
    return 1
  fi

  mv "$manifest_tmp" "$manifest"
  echo "fetched $fetched pinned upstream source(s); manifest in $manifest"
  return "$status"
}

# Three pins, two source commits, one local repo: no network and no runner needed,
# so the sharing rule is checked wherever this script is.
selftest() {
  local src rev rev2 notes=""
  root="$(mktemp -d)"
  src="$root/reference"
  git init --quiet "$src"
  git -C "$src" config user.email selftest@ferrox.invalid
  git -C "$src" config user.name selftest
  git -C "$src" config uploadpack.allowAnySHA1InWant true
  echo one >"$src/file.txt"
  git -C "$src" add file.txt
  git -C "$src" commit --quiet -m one
  rev="$(git -C "$src" rev-parse HEAD)"
  echo two >"$src/file.txt"
  git -C "$src" commit --quiet -am two
  rev2="$(git -C "$src" rev-parse HEAD)"

  mkdir -p "$root/upstream"
  cat >"$root/upstream/pins.toml" <<EOF
[sources.alpha]
repo = "$src"
rev  = "$rev"

[sources.beta]
repo = "$src"
rev  = "$rev"

[sources.gamma]
repo = "$src"
rev  = "$rev2"

[sources.delta]
repo = "$src"
rev  = "$rev"
EOF

  cd "$root"
  pins_file="upstream/pins.toml"
  manifest="upstream/manifest.toml"

  run_all || notes="$notes the shared run exited red;"
  [[ -d upstream/alpha/.git && ! -L upstream/alpha ]] ||
    notes="$notes alpha does not hold the real checkout;"
  [[ -L upstream/beta && "$(readlink upstream/beta)" == alpha ]] ||
    notes="$notes beta is its own clone of a commit alpha already holds;"
  [[ -n "$(find upstream/alpha/.git/refs -type f -print -quit)" ]] ||
    notes="$notes a fetched checkout has no ref file for artifact packaging to preserve;"
  [[ -L upstream/delta && "$(readlink upstream/delta)" == alpha ]] ||
    notes="$notes delta is its own clone of a commit alpha already holds;"
  [[ "$(git -C upstream/beta rev-parse HEAD)" == "$rev" ]] ||
    notes="$notes beta does not read alpha's checkout at its pin;"
  [[ "$(git -C upstream/gamma rev-parse HEAD)" == "$rev2" ]] ||
    notes="$notes gamma shares a checkout of a commit it is not pinned to;"
  local shares
  shares="$(grep -c '^shares' upstream/manifest.toml || true)"
  [[ "$shares" == "2" ]] || notes="$notes the manifest accounts for $shares shared checkout(s), not 2;"

  # Rerunning over the tree it just made must not re-clone or re-link.
  run_all || notes="$notes the rerun exited red;"
  [[ -L upstream/beta && -d upstream/alpha/.git && ! -L upstream/alpha ]] ||
    notes="$notes the rerun undid the sharing;"

  # A run naming only the alias owes both stanzas: the link has to have something to read.
  rm -rf upstream/alpha upstream/beta upstream/gamma upstream/delta upstream/manifest.toml
  only_list=beta
  run_all || notes="$notes an alias-only run exited red;"
  only_list=""
  [[ -L upstream/beta && -d upstream/alpha/.git ]] ||
    notes="$notes an alias-only run left the link with no checkout to read;"
  local stanzas
  stanzas="$(grep -c '^\[checkout\.' upstream/manifest.toml || true)"
  [[ "$stanzas" == "2" ]] || notes="$notes an alias-only run recorded $stanzas checkouts, not 2;"

  # A worktree reads every shared copy through a link: those must not be re-cloned,
  # which is the whole reason the links exist.
  git init --quiet "$root/shared"
  git -C "$root/shared" remote add origin "$src"
  git -C "$root/shared" fetch --quiet --no-tags --depth 1 origin "$rev"
  git -C "$root/shared" checkout --quiet FETCH_HEAD
  mkdir -p "$root/wt/upstream"
  ln -s "$root/shared" "$root/wt/upstream/alpha"
  cp upstream/pins.toml "$root/wt/upstream/pins.toml"
  cd "$root/wt"
  run_all || notes="$notes a tree of linked copies exited red;"
  [[ -L upstream/alpha && "$(readlink upstream/alpha)" == "$root/shared" ]] ||
    notes="$notes a linked-in checkout was replaced by a fresh clone;"
  [[ -L upstream/delta && "$(git -C upstream/delta rev-parse HEAD)" == "$rev" ]] ||
    notes="$notes a link made over linked copies does not read its pin;"

  # A pin that moves off a checkout holding notes is refused, and clearing the
  # notes is what lets it run: nothing here may silently discard a reader's work.
  cd "$root"
  echo three >"$src/file.txt"
  git -C "$src" commit --quiet -am three
  local rev3
  rev3="$(git -C "$src" rev-parse HEAD)"
  echo "reading notes" >upstream/alpha/notes.md
  cat >upstream/pins.toml <<EOF
[sources.alpha]
repo = "$src"
rev  = "$rev3"
EOF
  local dirty_status=0
  run_all || dirty_status=1
  [[ "$dirty_status" == 1 ]] || notes="$notes a move over uncommitted notes exited green;"
  [[ -f upstream/alpha/notes.md ]] ||
    notes="$notes the refusal deleted the notes it promised to keep;"
  [[ "$(git -C upstream/alpha rev-parse HEAD)" == "$rev" ]] ||
    notes="$notes the refusal still moved alpha off its commit;"
  rm -f upstream/alpha/notes.md
  run_all || notes="$notes clearing the notes did not let the move run;"
  [[ "$(git -C upstream/alpha rev-parse HEAD)" == "$rev3" ]] ||
    notes="$notes alpha did not reach its new pin once the notes were cleared;"

  # A directory that is not a checkout is a reader's notes too: refuse it unless replace.
  rm -rf upstream/alpha
  mkdir -p upstream/alpha
  echo "hand notes" >upstream/alpha/notes.md
  local refusal not_checkout=0
  refusal="$(run_all 2>&1)" || not_checkout=1
  [[ "$not_checkout" == 1 ]] ||
    notes="$notes a non-checkout directory was deleted without --replace;"
  [[ "$refusal" == *"not a checkout"* ]] ||
    notes="$notes the refusal did not name the non-checkout directory;"
  [[ -f upstream/alpha/notes.md ]] ||
    notes="$notes the refusal deleted a non-checkout directory;"
  replace=1
  run_all || notes="$notes --replace did not replace a non-checkout directory;"
  replace=0
  [[ -d upstream/alpha/.git ]] ||
    notes="$notes --replace left a non-checkout directory;"

  # A worktree's `.git` is a file, not a directory, and is still a checkout.
  rm -rf upstream/alpha
  mkdir -p upstream/alpha
  echo "gitdir: elsewhere" >upstream/alpha/.git
  echo "worktree notes" >upstream/alpha/notes.md
  run_all || notes="$notes a .git-file checkout was refused;"
  [[ -d upstream/alpha/.git ]] ||
    notes="$notes the .git-file checkout was not replaced;"

  # A real worktree keeps a `.git` file: at its pin it is left alone, and off its
  # pin with notes it is refused rather than deleted.
  rm -rf upstream/alpha
  git -C "$src" worktree add --quiet --detach "$root/upstream/alpha" "$rev3"
  echo "worktree note" >upstream/alpha/notes.md
  run_all || notes="$notes a .git-file worktree at its pin exited red;"
  [[ -f upstream/alpha/notes.md ]] ||
    notes="$notes a .git-file worktree at its pin was re-cloned;"
  echo five >"$src/file.txt"
  git -C "$src" commit --quiet -am five
  local rev5
  rev5="$(git -C "$src" rev-parse HEAD)"
  cat >upstream/pins.toml <<EOF
[sources.alpha]
repo = "$src"
rev  = "$rev5"
EOF
  local worktree_refusal worktree_status=0
  worktree_refusal="$(run_all 2>&1)" || worktree_status=1
  [[ "$worktree_status" == 1 ]] ||
    notes="$notes a dirty .git-file worktree was replaced;"
  [[ "$worktree_refusal" == *"uncommitted reading notes"* ]] ||
    notes="$notes the worktree refusal did not name the notes;"
  [[ -f upstream/alpha/notes.md ]] ||
    notes="$notes the worktree refusal deleted the notes;"
  [[ "$(git -C upstream/alpha rev-parse HEAD)" == "$rev3" ]] ||
    notes="$notes the worktree refusal moved off its commit;"
  rm -f upstream/alpha/notes.md
  run_all || notes="$notes clearing the worktree notes did not let the move run;"
  [[ "$(git -C upstream/alpha rev-parse HEAD)" == "$rev5" ]] ||
    notes="$notes the worktree checkout did not reach its new pin;"

  # --replace is the artifact handoff's opt-in: the tree it names is disposable.
  echo four >"$src/file.txt"
  git -C "$src" commit --quiet -am four
  local rev4
  rev4="$(git -C "$src" rev-parse HEAD)"
  echo "handoff bytes" >upstream/alpha/notes.md
  cat >upstream/pins.toml <<EOF
[sources.alpha]
repo = "$src"
rev  = "$rev4"
EOF
  replace=1
  run_all || notes="$notes a replace run over a dirty handoff exited red;"
  replace=0
  [[ "$(git -C upstream/alpha rev-parse HEAD)" == "$rev4" ]] ||
    notes="$notes --replace left alpha off its new pin;"
  [[ ! -f upstream/alpha/notes.md ]] ||
    notes="$notes --replace kept the tree it was told to replace;"

  # A pin may not turn a source name into a path, a rev into a git option, or a
  # repo into a transport that runs a command.
  local marker="$root/injected"
  cat >upstream/pins.toml <<EOF
[sources.alpha]
repo = "$src"
rev  = "--upload-pack=sh -c 'touch $marker'"
EOF
  local injection_status=0
  run_all || injection_status=1
  [[ "$injection_status" == 1 ]] ||
    notes="$notes a rev that reads as a git option was accepted;"
  [[ ! -e "$marker" ]] || notes="$notes a rev that reads as a git option ran;"

  mkdir -p "$root/victim"
  echo keep >"$root/victim/SENTINEL"
  cat >upstream/pins.toml <<EOF
[sources.../victim]
repo = "$src"
rev  = "$rev"
EOF
  local traversal_status=0
  replace=1
  run_all || traversal_status=1
  replace=0
  [[ "$traversal_status" == 1 ]] ||
    notes="$notes a path-traversing source name was accepted;"
  [[ -f "$root/victim/SENTINEL" ]] ||
    notes="$notes a path-traversing source name deleted the victim;"

  rm -f "$marker"
  cat >upstream/pins.toml <<EOF
[sources.alpha]
repo = "ext::sh -c 'touch $marker'"
rev  = "$rev"
EOF
  local transport_status=0
  run_all || transport_status=1
  [[ "$transport_status" == 1 ]] ||
    notes="$notes a repo using the ext transport was accepted;"
  [[ ! -e "$marker" ]] || notes="$notes a repo using the ext transport ran;"

  rm -rf "$root"
  if [[ -n "$notes" ]]; then
    echo "::error::self-test: $notes"
    return 1
  fi
  echo "ok: self-test — one checkout per repo and rev, aliases link, a pin at another rev clones, notes refuse a move, --replace moves a handoff's tree, unsafe pins are refused"
}

if [[ "$selftest" -eq 1 ]]; then
  selftest
  exit $?
fi

if [[ ! -f "$pins_file" ]]; then
  echo "::error::$pins_file is missing; nothing to fetch"
  exit 1
fi

run_all
exit $?
