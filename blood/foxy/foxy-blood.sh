#!/bin/sh
# Run the Blood foxy CLI. In a release package it execs the sibling binary; in a
# repository checkout it builds foxy-blood-bin when missing or when
# FOXY_BLOOD_REBUILD=1.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin="$here/foxy-blood-bin"
if [ ! -x "$bin" ] && [ -x "$here/foxy-blood" ]; then
  exec "$here/foxy-blood" "$@"
fi
if [ ! -x "$bin" ] || [ "${FOXY_BLOOD_REBUILD:-0}" = 1 ]; then
  PATH="$HOME/.blood/bin:$PATH" BLOOD_CPU=native \
    blood build "$here" --release --opt 3 --lto thin -o "$bin"
fi
exec "$bin" "$@"
