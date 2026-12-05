#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

status=0

if [[ ! -d crates/ferrox-core/src ]]; then
  echo "::error::crates/ferrox-core/src is missing, so the leak scan would pass on nothing"
  exit 1
fi

# git grep exits 1 for no match and anything else is a scan failure, which must
# not read as "clean". check-merge-markers.sh uses the same split.
scan() {
  local message="$1" code=0
  shift
  git grep -I -n "$@" || code=$?
  case "$code" in
    0) echo "::error::$message"; status=1 ;;
    1) : ;;
    *) echo "::error::git grep failed with status $code while scanning for: $message"; status=1 ;;
  esac
}

scan "ferrox-core must not resolve DNS — the parser decides without a resolver (see transport.rs)" \
  -E 'to_socket_addrs|lookup_host|getaddrinfo|hickory|trust-dns' -- crates/ferrox-core/src

scan "ferrox-core must not launder lifetimes — the allocation gate is zero, use borrows" \
  -E 'Box::leak|mem::forget|::forget\(|ManuallyDrop|into_raw' -- crates/ferrox-core/src

scan "ferrox-core is a library — printing lives in ferrox-bench/ferrox-app" \
  -E 'println!|print!|eprintln!|eprint!|dbg!' -- crates/ferrox-core/src

scan "ferrox-core must stay deterministic — wall-clock reads live in ferrox-bench (four named exceptions: kcp/ is retransmission-timed by definition, chacha/calibrate.rs picks between two byte-identical one-block cores, tls/shaped/client.rs and tls/reality.rs bound a handshake by one absolute deadline)" \
  -E 'Instant::now|SystemTime::now' -- crates/ferrox-core/src \
  ':!crates/ferrox-core/src/kcp/**' \
  ':!crates/ferrox-core/src/chacha/calibrate.rs' \
  ':!crates/ferrox-core/src/tls/shaped/client.rs' \
  ':!crates/ferrox-core/src/tls/reality.rs'

exit "$status"
