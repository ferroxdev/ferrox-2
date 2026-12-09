#!/bin/sh
real="${FERROX_REAL_BIN:?FERROX_REAL_BIN unset}"
if [ "$1" = "run" ] && grep -q '"socks"' "$3" 2>/dev/null; then
	exec valgrind --tool=massif --massif-out-file="${MASSIF_DIR:?MASSIF_DIR unset}/massif.%p.out" "$real" "$@"
fi
exec "$real" "$@"
