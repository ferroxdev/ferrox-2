#!/bin/sh
set -eu
client=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$client/target/client-metrics.txt"}
bin_dir=${2:-"$client/target/release"}
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ferrox-client-measure.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
: > "$out"

measure() {
    name=$1
    bin=$2
    if [ ! -x "$bin" ]; then
        echo "measure: $bin is missing" >&2
        return 1
    fi
    size=$(stat -f%z "$bin")
    dir="$tmp/$name"
    log="$tmp/$name.log"
    mkdir -p "$dir"
    start=$(python3 -c 'import time; print(time.time_ns())')
    FERROX_CLIENT_DIR="$dir" "$bin" >"$log" 2>&1 &
    pid=$!
    ready=0
    deadline=$(( $(date +%s) + 30 ))
    while [ "$(date +%s)" -lt "$deadline" ]; do
        if grep -q " ready$" "$log" 2>/dev/null; then
            ready=1
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.001
    done
    if [ "$ready" -ne 1 ]; then
        echo "measure: $name did not become ready" >&2
        sed -n '1,60p' "$log" >&2 || true
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        return 1
    fi
    end=$(python3 -c 'import time; print(time.time_ns())')
    cold_ms=$(( (end - start) / 1000000 ))
    sleep 3
    rss=$(ps -o rss= -p "$pid" | tr -d ' ')
    lifetime_cpu=$(ps -o %cpu= -p "$pid" | tr -d ' ')
    top_out="$tmp/$name.top"
    top -l 2 -s 1 -pid "$pid" -stats pid,cpu,mem >"$top_out" 2>/dev/null || true
    interval_cpu=$(awk '$1 ~ /^[0-9]+$/ && NF == 3 { cpu=$2 } END { if (cpu != "") print cpu }' "$top_out")
    top_mem=$(awk '$1 ~ /^[0-9]+$/ && NF == 3 { mem=$3 } END { if (mem != "") print mem }' "$top_out")
    [ -n "$interval_cpu" ] || interval_cpu=NA
    [ -n "$top_mem" ] || top_mem=NA
    printf '%s binary_bytes=%s rss_kib=%s lifetime_cpu_pct=%s idle_cpu_pct=%s top_mem=%s cold_start_ms=%s\n' \
        "$name" "$size" "$rss" "$lifetime_cpu" "$interval_cpu" "$top_mem" "$cold_ms" | tee -a "$out"
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}

measure native "$bin_dir/ferrox-gui-native"
measure slint "$bin_dir/ferrox-gui-slint"
