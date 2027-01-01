#!/usr/bin/env bash
# One carrier of the ferrox-vs-arman A/B: one pinned edge, one minted pass, one
# origin and payload, alternating the engine each round so a shift in the tunnel
# hits both. The edge is pinned by name and by the one IP both engines dial
# (ferrox `edgeAddress`, arman `SetEdge`), because the catalogue hands out a new
# server per dial and would compare two tunnels, not two engines. The exit IP is
# recorded per engine: the provider allocates egress per session, so the server
# is the same even when the two exits differ; the trace's `colo` and a spread of
# tunnels on one session tell two exits apart from two metros. The pair is
# re-dialled up to SAME_IP_TRIES for a shared egress, and REQUIRE_SAME_IP=1
# rejects an edge that never lands one rather than compare two egress
# allocations. After the rounds,
# small probes record TTFB, successive-sample jitter and probe loss per engine;
# a lost probe rejects an egress, while a slow but alive one is kept with a
# warning so a slow runner still produces a cell. Linux only: CPU and peak RSS
# come from /proc.
# Durations are measured, never gated.
set -euo pipefail

: "${FERROX_BIN:?set FERROX_BIN to a ferrox-app binary}"
: "${ARMAN_TEST:?set ARMAN_TEST to the compiled arman TestFoxyAB binary}"
: "${PASS_FILE:?set PASS_FILE to the minted foxy-pass.json}"
: "${CARRIER:?set CARRIER to h2 or h3}"
BLOOD_BIN="${BLOOD_BIN:-}"
: "${COUNTRY:?set COUNTRY to the pinned country code}"

OUT="${OUT:-target/foxy-ab/legs.tsv}"
RES_OUT="${RES_OUT:-target/foxy-ab/resources.tsv}"
PROBES_OUT="${PROBES_OUT:-target/foxy-ab/probes.tsv}"
SESS_OUT="${SESS_OUT:-target/foxy-ab/sessions.tsv}"
WORK="${WORK:-target/foxy-ab/work-$CARRIER}"
GROUP_OUT="${GROUP_OUT:-$WORK/group-legs.tsv}"
FERROX_PORT="${FERROX_PORT:-11901}"
ARMAN_PORT="${ARMAN_PORT:-11902}"
BLOOD_PORT="${BLOOD_PORT:-11904}"
# Shared mode: the OWNER engine owns the one Foxy session and serves SOCKS; both
# relays dial it, so the cell compares the local relay and holds the Foxy
# transport constant at one session and one egress.
OWNER_PORT="${OWNER_PORT:-11903}"
OWNER="${OWNER:-arman}"
SHARED="${SHARED:-0}"
case "$SHARED" in
  1|true|yes) SHARED=1 ;;
  *) SHARED=0 ;;
esac
HAS_BLOOD=0
if [ -n "$BLOOD_BIN" ] && [ "$SHARED" != 1 ]; then HAS_BLOOD=1; fi
if [ -n "$BLOOD_BIN" ] && [ "$SHARED" = 1 ]; then
  echo "foxy-ab($CARRIER): BLOOD_BIN is measured in direct mode; shared mode keeps ferrox and arman" >&2
fi
case "$OWNER" in
  arman|ferrox) ;;
  *) echo "foxy-ab: OWNER must be arman or ferrox" >&2; exit 2 ;;
esac
ROUNDS="${ROUNDS:-3}"
DOWN_BYTES="${DOWN_BYTES:-10485760}"
UP_BYTES="${UP_BYTES:-4194304}"
MAX_EDGES="${MAX_EDGES:-8}"
EDGE_TTFB_MAX="${EDGE_TTFB_MAX:-0.060}"
# The provider allocates egress per session, so two engines that dial the same
# edge can still exit different addresses. Re-dial once for a shared egress
# before a cell is accepted, and let REQUIRE_SAME_IP turn a differing pair into
# a rejected edge rather than a warning: a ratio between two exits is not a
# measurement of the two engines.
SAME_IP_TRIES="${SAME_IP_TRIES:-2}"
REQUIRE_SAME_IP="${REQUIRE_SAME_IP:-0}"
case "$SAME_IP_TRIES" in
  ''|*[!0-9]*|0) SAME_IP_TRIES=1 ;;
esac
LATENCY_PROBES="${LATENCY_PROBES:-15}"
PROBE_TIMEOUT="${PROBE_TIMEOUT:-10}"
# One session can hold several tunnels; asking for the exit on each says whether
# the provider allocates egress per session (stable address) or per tunnel.
SAME_SESSION_PROBES="${SAME_SESSION_PROBES:-4}"
case "$SAME_SESSION_PROBES" in
  ''|*[!0-9]*) SAME_SESSION_PROBES=0 ;;
esac
TRACE_URL="${TRACE_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
DOWN_URL="${DOWN_URL:-https://speed.cloudflare.com/__down?bytes=$DOWN_BYTES}"
WARM_DL_URL="${WARM_DL_URL:-https://speed.cloudflare.com/__down?bytes=8388608}"
UP_URL="${UP_URL:-https://speed.cloudflare.com/__up}"
PROBE_URL="${PROBE_URL:-$TRACE_URL}"

mkdir -p "$WORK" "$(dirname "$OUT")" "$(dirname "$RES_OUT")" "$(dirname "$PROBES_OUT")" "$(dirname "$SESS_OUT")"
WORK="$(cd "$WORK" && pwd)"
GROUP_OUT="${GROUP_OUT:-$WORK/group-legs.tsv}"
touch "$OUT" "$RES_OUT" "$PROBES_OUT" "$SESS_OUT"

FERROX_LOG="$WORK/ferrox.log"
ARMAN_LOG="$WORK/arman.log"
BLOOD_LOG="$WORK/blood.log"
OWNER_LOG="$WORK/owner.log"
: >"$FERROX_LOG"
: >"$ARMAN_LOG"
: >"$BLOOD_LOG"
: >"$OWNER_LOG"

FERROX_PID=""
ARMAN_PID=""
BLOOD_PID=""
BLOOD_CLI_PID=""
OWNER_PID=""
EDGE=""
EDGE_IP=""
IP_F=""
IP_A=""
IP_B=""

stop() {
  local pid="$1"
  [ -n "$pid" ] || return 0
  kill -TERM "$pid" 2>/dev/null || true
  for _ in $(seq 1 20); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.5
  done
  kill -KILL "$pid" 2>/dev/null || true
}

stop_ferrox() {
  stop "$FERROX_PID"
  FERROX_PID=""
}

stop_arman() {
  stop "$ARMAN_PID"
  ARMAN_PID=""
}

stop_blood() {
  if [ -n "$BLOOD_CLI_PID" ]; then
    stop "$BLOOD_CLI_PID"
    BLOOD_CLI_PID=""
  fi
  stop "$BLOOD_PID"
  BLOOD_PID=""
}

stop_owner() {
  stop "$OWNER_PID"
  OWNER_PID=""
}

cleanup() {
  stop_blood
  stop_arman
  stop_ferrox
  stop_owner
}
trap cleanup EXIT

die() {
  echo "foxy-ab($CARRIER): $*" >&2
  exit 1
}

wait_tcp() {
  local port="$1" pid="$2" end=$((SECONDS + 30))
  while ((SECONDS < end)); do
    kill -0 "$pid" 2>/dev/null || return 1
    if python3 -c "import socket,sys; socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=1).close()" "$port" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

cpu_ticks() {
  awk '{print $14+$15}' "/proc/$1/stat" 2>/dev/null || echo 0
}

peak_rss_kib() {
  awk '/VmHWM/{print $2}' "/proc/$1/status" 2>/dev/null || echo 0
}

# trace_meta port file -> "loc ip colo"; the first h3 request after the probe can
# fail in the framing layer, so a fresh session gets three tries.
trace_meta() {
  for _try in 1 2 3; do
    if curl -sS --fail --max-time 20 \
      --socks5-hostname "127.0.0.1:$1" "$TRACE_URL" -o "$2"; then
      awk -F= '$1=="loc"{loc=$2} $1=="ip"{ip=$2} $1=="colo"{colo=$2} END{print loc, ip, colo}' "$2"
      return 0
    fi
    sleep 1
  done
  return 1
}

# A host:port for every catalogue edge in the pinned country, unless EDGE is set.
edges_in_country() {
  if [ -n "${EDGE:-}" ]; then
    printf '%s\n' "$EDGE"
    return 0
  fi
  "$FERROX_BIN" edges 2>/dev/null | COUNTRY="$COUNTRY" python3 -c '
import json, os, sys
want = os.environ["COUNTRY"].upper()
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        edge = json.loads(line)
    except ValueError:
        continue
    if (edge.get("country") or "").upper() != want:
        continue
    host, port = edge.get("host"), edge.get("port")
    if not host or not port:
        continue
    print(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
' || true
}

# resolve_edge_ip host:port -> the bare IP both engines dial, IPv4 first.
resolve_edge_ip() {
  EDGE="$1" python3 -c '
import os, socket, sys
host = os.environ["EDGE"].rpartition(":")[0]
host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
for family in (socket.AF_INET, socket.AF_INET6):
    try:
        infos = socket.getaddrinfo(host, None, family, socket.SOCK_STREAM)
    except OSError:
        continue
    if infos:
        print(infos[0][4][0])
        sys.exit(0)
sys.exit(1)
'
}

# edge_address host:port ip -> ip:port, bracketed for IPv6.
edge_address() {
  EDGE="$1" EDGE_IP="$2" python3 -c '
import os
port = os.environ["EDGE"].rpartition(":")[2]
ip = os.environ["EDGE_IP"]
print(f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}")
'
}

write_ferrox_config() {
  local edge="$1" edge_addr="$2"
  EDGE="$edge" EDGE_ADDR="$edge_addr" PASS_FILE="$PASS_FILE" \
    CARRIER="$CARRIER" COUNTRY="$COUNTRY" PORT="${PORT:-$FERROX_PORT}" \
    OUT_JSON="${OUT_JSON:-$WORK/ferrox.json}" python3 -c '
import json, os
from urllib.parse import quote
token = json.load(open(os.environ["PASS_FILE"]))["pass"]
host, _, port = os.environ["EDGE"].rpartition(":")
host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
link = "foxy://?host=" + quote(host, safe=":[]") + "&port=" + port
settings = {
    "pass": token,
    "link": link,
    "country": os.environ["COUNTRY"],
    "carrier": os.environ["CARRIER"],
    "exitProbe": "www.cloudflare.com/cdn-cgi/trace",
}
if os.environ["EDGE_ADDR"]:
    settings["edgeAddress"] = os.environ["EDGE_ADDR"]
doc = {
    "inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                  "port": int(os.environ["PORT"])}],
    "outbounds": [{"protocol": "foxy", "settings": settings}],
}
json.dump(doc, open(os.environ["OUT_JSON"], "w"))
'
  chmod 600 "${OUT_JSON:-$WORK/ferrox.json}"
}

start_ferrox() {
  local edge="$1" edge_ip="$2" edge_addr
  edge_addr=$(edge_address "$edge" "$edge_ip")
  PORT="$FERROX_PORT" OUT_JSON="$WORK/ferrox.json" write_ferrox_config "$edge" "$edge_addr"
  FOXY_DEBUG=1 "$FERROX_BIN" run -c "$WORK/ferrox.json" >>"$FERROX_LOG" 2>&1 &
  FERROX_PID=$!
  wait_tcp "$FERROX_PORT" "$FERROX_PID"
}

start_arman() {
  local edge="$1" edge_ip="$2"
  local token
  token=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pass"])' "$PASS_FILE")
  rm -f "$WORK/arman.ready"
  FOXY_AB_TOKEN="$token" FOXY_AB_EDGE="$edge" FOXY_AB_EDGE_ADDR="$edge_ip" \
    FOXY_AB_TRANSPORT="$CARRIER" FOXY_AB_LISTEN="127.0.0.1:$ARMAN_PORT" \
    FOXY_AB_READY="$WORK/arman.ready" \
    "$ARMAN_TEST" -test.run '^TestFoxyAB$' -test.v -test.timeout 0 >>"$ARMAN_LOG" 2>&1 &
  ARMAN_PID=$!
  wait_tcp "$ARMAN_PORT" "$ARMAN_PID"
}

start_blood() {
  local edge="$1" edge_ip="$2" edge_addr
  edge_addr=$(edge_address "$edge" "$edge_ip")
  local conf="$WORK/blood-conf-$CARRIER"
  mkdir -p "$conf"
  rm -f "$conf/lane.pid" "$conf/lane.meta"
  # FERROX_BIN points at the comparator ferrox-app for the other engines; the Blood CLI must spawn its own worker.
  FERROX_BIN="$BLOOD_BIN" FERROX_CONF_DIR="$conf" "$BLOOD_BIN" serve --foxy \
    --edge "$edge" --edge-address "$edge_addr" \
    --pass-file "$PASS_FILE" --country "$COUNTRY" --carrier "$CARRIER" \
    --fronts socks --socks "$BLOOD_PORT" >>"$BLOOD_LOG" 2>&1 &
  BLOOD_CLI_PID=$!
  if ! wait_tcp "$BLOOD_PORT" "$BLOOD_CLI_PID"; then
    return 1
  fi
  BLOOD_PID=""
  for _ in $(seq 1 50); do
    if [ -s "$conf/lane.pid" ]; then
      read -r BLOOD_PID < "$conf/lane.pid" || true
      if [ -n "$BLOOD_PID" ] && kill -0 "$BLOOD_PID" 2>/dev/null; then
        return 0
      fi
    fi
    sleep 0.1
  done
  BLOOD_PID="$BLOOD_CLI_PID"
  return 0
}

write_ferrox_relay_config() {
  PORT="$FERROX_PORT" UPSTREAM="$OWNER_PORT" OUT_JSON="$WORK/ferrox.json" python3 -c '
import json, os
doc = {
    "inbounds": [{"protocol": "socks", "listen": "127.0.0.1",
                  "port": int(os.environ["PORT"])}],
    "outbounds": [{"protocol": "socks",
                   "settings": {"servers": [{"address": "127.0.0.1",
                                             "port": int(os.environ["UPSTREAM"])}]}}],
}
json.dump(doc, open(os.environ["OUT_JSON"], "w"))
'
  chmod 600 "$WORK/ferrox.json"
}

start_owner() {
  local edge="$1" edge_ip="$2"
  local token
  token=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["pass"])' "$PASS_FILE")
  rm -f "$WORK/owner.ready"
  FOXY_AB_TOKEN="$token" FOXY_AB_EDGE="$edge" FOXY_AB_EDGE_ADDR="$edge_ip" \
    FOXY_AB_TRANSPORT="$CARRIER" FOXY_AB_LISTEN="127.0.0.1:$OWNER_PORT" \
    FOXY_AB_READY="$WORK/owner.ready" \
    "$ARMAN_TEST" -test.run '^TestFoxyAB$' -test.v -test.timeout 0 >>"$OWNER_LOG" 2>&1 &
  OWNER_PID=$!
  wait_tcp "$OWNER_PORT" "$OWNER_PID"
}

start_ferrox_owner() {
  local edge="$1" edge_ip="$2" edge_addr
  edge_addr=$(edge_address "$edge" "$edge_ip")
  PORT="$OWNER_PORT" OUT_JSON="$WORK/owner.json" write_ferrox_config "$edge" "$edge_addr"
  FOXY_DEBUG=1 "$FERROX_BIN" run -c "$WORK/owner.json" >>"$OWNER_LOG" 2>&1 &
  OWNER_PID=$!
  wait_tcp "$OWNER_PORT" "$OWNER_PID"
}

start_shared_owner() {
  if [ "$OWNER" = ferrox ]; then start_ferrox_owner "$@"; else start_owner "$@"; fi
}

start_ferrox_relay() {
  write_ferrox_relay_config
  FOXY_DEBUG=1 "$FERROX_BIN" run -c "$WORK/ferrox.json" >>"$FERROX_LOG" 2>&1 &
  FERROX_PID=$!
  wait_tcp "$FERROX_PORT" "$FERROX_PID"
}

start_arman_relay() {
  rm -f "$WORK/arman.ready"
  FOXY_AB_UPSTREAM="127.0.0.1:$OWNER_PORT" \
    FOXY_AB_LISTEN="127.0.0.1:$ARMAN_PORT" FOXY_AB_READY="$WORK/arman.ready" \
    "$ARMAN_TEST" -test.run '^TestFoxyABShared$' -test.v -test.timeout 0 >>"$ARMAN_LOG" 2>&1 &
  ARMAN_PID=$!
  wait_tcp "$ARMAN_PORT" "$ARMAN_PID"
}

# rate_row engine direction round bytes seconds
rate_row() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$CARRIER" "$1" "$2" "$3" "$4" "$5" >>"$GROUP_OUT"
}

# download port file [url] -> "code bytes seconds"
download() {
  local code=0 timing
  timing=$(curl -sS --fail --max-time 180 \
    --socks5-hostname "127.0.0.1:$1" \
    -w '%{size_download} %{time_total}' "${3:-$DOWN_URL}" -o "$2") || code=$?
  echo "$code ${timing:-0 0}"
}

# upload port file -> "code bytes seconds"
upload() {
  local code=0 timing
  timing=$(curl -sS --fail --max-time 180 \
    --socks5-hostname "127.0.0.1:$1" -H 'Expect:' \
    -X POST --data-binary "@$2" -w '%{size_upload} %{time_total}' \
    "$UP_URL" -o /dev/null) || code=$?
  echo "$code ${timing:-0 0}"
}

# probe port -> "ok connect ttfb total", a lost probe being "0 0 0 0". A
# response that arrives is a delivery; a timeout or a reset is the loss this
# layer can see, and TTFB is the latency it adds.
probe() {
  local code=0 timing
  timing=$(curl -sS --max-time "$PROBE_TIMEOUT" \
    --socks5-hostname "127.0.0.1:$1" \
    -w '%{time_connect} %{time_starttransfer} %{time_total}' \
    "$PROBE_URL" -o /dev/null) || code=$?
  if [ "$code" = 0 ]; then
    echo "1 ${timing:-0 0 0}"
  else
    echo "0 0 0 0"
  fi
}

attempt=0
FOUND=0
while IFS= read -r candidate; do
  [ -n "$candidate" ] || continue
  attempt=$((attempt + 1))
  if [ "$attempt" -gt "$MAX_EDGES" ]; then
    break
  fi
  echo "foxy-ab($CARRIER): trying edge $candidate ($attempt/$MAX_EDGES)"
  if ! edge_ip=$(resolve_edge_ip "$candidate"); then
    echo "foxy-ab($CARRIER): $candidate did not resolve" >&2
    continue
  fi
  landed=0
  for try in $(seq 1 "$SAME_IP_TRIES"); do
    stop_blood
    stop_arman
    stop_ferrox
    stop_owner
    if [ "$SHARED" = 1 ]; then
      if ! start_shared_owner "$candidate" "$edge_ip"; then
        echo "foxy-ab($CARRIER): owner did not serve on $candidate; see $OWNER_LOG" >&2
        stop_owner
        continue 2
      fi
      if ! read -r loc ip_o _ <<<"$(trace_meta "$OWNER_PORT" "$WORK/owner-trace.txt")"; then
        echo "foxy-ab($CARRIER): owner trace through $candidate failed" >&2
        stop_owner
        continue 2
      fi
      if [ -z "$ip_o" ] || [ "$loc" != "$COUNTRY" ]; then
        echo "foxy-ab($CARRIER): owner exits $loc at $ip_o, wanted $COUNTRY" >&2
        stop_owner
        continue 2
      fi
      if ! start_ferrox_relay; then
        echo "foxy-ab($CARRIER): ferrox relay did not serve; see $FERROX_LOG" >&2
        stop_ferrox
        stop_owner
        continue 2
      fi
      if ! start_arman_relay; then
        echo "foxy-ab($CARRIER): arman relay did not serve; see $ARMAN_LOG" >&2
        stop_arman
        stop_ferrox
        stop_owner
        continue 2
      fi
      if ! read -r loc ip_f colo_f <<<"$(trace_meta "$FERROX_PORT" "$WORK/ferrox-trace.txt")"; then
        echo "foxy-ab($CARRIER): ferrox relay trace through $candidate failed" >&2
        stop_arman
        stop_ferrox
        stop_owner
        continue 2
      fi
      if [ -z "$ip_f" ] || [ "$ip_f" != "$ip_o" ]; then
        echo "foxy-ab($CARRIER): ferrox relay exits $ip_f, owner $ip_o" >&2
        stop_arman
        stop_ferrox
        stop_owner
        continue 2
      fi
      if ! read -r loc_a ip_a colo_a <<<"$(trace_meta "$ARMAN_PORT" "$WORK/arman-trace.txt")"; then
        echo "foxy-ab($CARRIER): arman relay trace through $candidate failed" >&2
        stop_arman
        stop_ferrox
        stop_owner
        continue 2
      fi
      if [ -z "$ip_a" ] || [ "$ip_a" != "$ip_o" ]; then
        echo "foxy-ab($CARRIER): arman relay exits $ip_a, owner $ip_o" >&2
        stop_arman
        stop_ferrox
        stop_owner
        continue 2
      fi
    else
      if ! start_ferrox "$candidate" "$edge_ip"; then
        echo "foxy-ab($CARRIER): $candidate did not serve; see $FERROX_LOG" >&2
        stop_ferrox
        continue 2
      fi
      if ! read -r loc ip_f colo_f <<<"$(trace_meta "$FERROX_PORT" "$WORK/ferrox-trace.txt")"; then
        echo "foxy-ab($CARRIER): ferrox trace through $candidate failed" >&2
        stop_ferrox
        continue 2
      fi
      if [ -z "$ip_f" ] || [ "$loc" != "$COUNTRY" ]; then
        echo "foxy-ab($CARRIER): $candidate exits $loc at $ip_f, wanted $COUNTRY" >&2
        stop_ferrox
        continue 2
      fi
      if ! start_arman "$candidate" "$edge_ip"; then
        echo "foxy-ab($CARRIER): arman did not serve on $candidate; see $ARMAN_LOG" >&2
        stop_arman
        stop_ferrox
        continue 2
      fi
      if ! read -r loc_a ip_a colo_a <<<"$(trace_meta "$ARMAN_PORT" "$WORK/arman-trace.txt")"; then
        echo "foxy-ab($CARRIER): arman trace through $candidate failed" >&2
        stop_arman
        stop_ferrox
        continue 2
      fi
      if [ -z "$ip_a" ] || [ "$loc_a" != "$COUNTRY" ]; then
        echo "foxy-ab($CARRIER): arman exits $loc_a at $ip_a through $candidate" >&2
        stop_arman
        stop_ferrox
        continue 2
      fi
      if [ "$HAS_BLOOD" = 1 ]; then
        if ! start_blood "$candidate" "$edge_ip"; then
          echo "foxy-ab($CARRIER): blood did not serve on $candidate; see $BLOOD_LOG" >&2
          stop_blood
          stop_arman
          stop_ferrox
          continue 2
        fi
        if ! read -r loc_b ip_b colo_b <<<"$(trace_meta "$BLOOD_PORT" "$WORK/blood-trace.txt")"; then
          echo "foxy-ab($CARRIER): blood trace through $candidate failed" >&2
          stop_blood
          stop_arman
          stop_ferrox
          continue 2
        fi
        if [ -z "$ip_b" ] || [ "$loc_b" != "$COUNTRY" ]; then
          echo "foxy-ab($CARRIER): blood exits $loc_b at $ip_b through $candidate" >&2
          stop_blood
          stop_arman
          stop_ferrox
          continue 2
        fi
      fi
    fi
    ttfb_f=$(probe "$FERROX_PORT" | awk '{print $3}')
    ttfb_a=$(probe "$ARMAN_PORT" | awk '{print $3}')
    ttfb_b=0
    if [ "$HAS_BLOOD" = 1 ]; then ttfb_b=$(probe "$BLOOD_PORT" | awk '{print $3}'); fi
    if awk -v f="$ttfb_f" -v a="$ttfb_a" -v b="$ttfb_b" -v hb="$HAS_BLOOD" 'BEGIN{exit !(f==0 || a==0 || (hb==1 && b==0))}'; then
      echo "::warning::foxy-ab($CARRIER): $candidate exits $COUNTRY but a probe is lost (ferrox ${ttfb_f}s, arman ${ttfb_a}s, blood ${ttfb_b}s); trying the next edge" >&2
      stop_blood
      stop_arman
      stop_ferrox
      stop_owner
      continue 2
    fi
    if awk -v f="$ttfb_f" -v a="$ttfb_a" -v b="$ttfb_b" -v hb="$HAS_BLOOD" -v m="$EDGE_TTFB_MAX" 'BEGIN{exit !(f>m || a>m || (hb==1 && b>m))}' ; then
      echo "::warning::foxy-ab($CARRIER): $candidate exits $COUNTRY above ${EDGE_TTFB_MAX}s (ferrox ${ttfb_f}s, arman ${ttfb_a}s, blood ${ttfb_b}s); keeping it so a slow runner still produces a cell" >&2
    fi
    same_all=0
    if [ "$ip_f" = "$ip_a" ]; then same_all=1; fi
    if [ "$HAS_BLOOD" = 1 ] && [ "$ip_b" != "$ip_f" ]; then same_all=0; fi
    if [ "$same_all" = 1 ]; then
      landed=1
      break
    fi
    if [ "$try" -lt "$SAME_IP_TRIES" ]; then
      if [ "$HAS_BLOOD" = 1 ]; then
        echo "foxy-ab($CARRIER): try $try/$SAME_IP_TRIES exits $ip_f (ferrox) / $ip_a (arman) / $ip_b (blood); re-dialing for a shared egress" >&2
      else
        echo "foxy-ab($CARRIER): try $try/$SAME_IP_TRIES exits $ip_f (ferrox) / $ip_a (arman); re-dialing for a shared egress" >&2
      fi
      stop_blood
      continue
    fi
  done
  if [ "$landed" = 1 ]; then
    EDGE="$candidate"
    EDGE_IP="$edge_ip"
    IP_F="$ip_f"
    IP_A="$ip_a"
    if [ "$HAS_BLOOD" = 1 ]; then IP_B="$ip_b"; fi
    FOUND=1
    break
  fi
  if [ "$REQUIRE_SAME_IP" = 1 ]; then
    echo "::warning::foxy-ab($CARRIER): $candidate exits $ip_f (ferrox) / $ip_a (arman) after $SAME_IP_TRIES tries; trying the next edge" >&2
    stop_arman
    stop_ferrox
    stop_owner
    continue
  fi
  # Not required: keep the differing pair so the session still reports absolute numbers, with same_ip=no.
  echo "::warning::foxy-ab($CARRIER): $candidate exits $ip_f (ferrox) / $ip_a (arman); the provider allocates egress per session" >&2
  EDGE="$candidate"
  EDGE_IP="$edge_ip"
  IP_F="$ip_f"
  IP_A="$ip_a"
  if [ "$HAS_BLOOD" = 1 ]; then IP_B="$ip_b"; fi
  FOUND=1
  break
done < <(edges_in_country)

[ "$FOUND" = 1 ] || die "no edge in $COUNTRY carried both engines"
if [ "$IP_F" = "$IP_A" ]; then
  SAME_IP=yes
else
  SAME_IP=no
fi
same_colo=unknown
if [ -n "$colo_f" ] && [ -n "$colo_a" ]; then
  if [ "$colo_f" = "$colo_a" ]; then same_colo=yes; else same_colo=no; fi
fi
if [ "$SHARED" = 1 ]; then
  echo "foxy-ab($CARRIER): shared mode: one $OWNER session dials $EDGE_IP through $EDGE; both relays exit $IP_F, same_ip=$SAME_IP, colo $colo_f/$colo_a"
elif [ "$HAS_BLOOD" = 1 ]; then
  echo "foxy-ab($CARRIER): three engines dial $EDGE_IP through $EDGE; exit $IP_F (ferrox) / $IP_A (arman) / $IP_B (blood), same_ip=$SAME_IP, colo $colo_f/$colo_a"
else
  echo "foxy-ab($CARRIER): both engines dial $EDGE_IP through $EDGE; exit $IP_F (ferrox) / $IP_A (arman), same_ip=$SAME_IP, colo $colo_f/$colo_a"
fi

if [ "$SAME_SESSION_PROBES" -gt 0 ]; then
  for engine in ferrox arman $( [ "$HAS_BLOOD" = 1 ] && echo blood ); do
    if [ "$engine" = ferrox ]; then port="$FERROX_PORT"; elif [ "$engine" = arman ]; then port="$ARMAN_PORT"; else port="$BLOOD_PORT"; fi
    for sample in $(seq 1 "$SAME_SESSION_PROBES"); do
      read -r _ sip scolo <<<"$(trace_meta "$port" "$WORK/$engine-spread.txt" || echo "")"
      if [ -n "$sip" ]; then
        printf '%s\t%s\t%s\t%s\t%s\n' "$CARRIER" "$engine" "$sample" "$sip" "$scolo" >>"$SESS_OUT"
      fi
    done
  done
fi

head -c "$UP_BYTES" /dev/urandom >"$WORK/payload.bin"

head -c 4194304 /dev/urandom >"$WORK/warm.bin"

: >"$GROUP_OUT"
HZ=$(getconf CLK_TCK 2>/dev/null || echo 100)
f_ticks=0
a_ticks=0
b_ticks=0

for round in $(seq 1 "$ROUNDS"); do
  if [ "$HAS_BLOOD" = 1 ]; then
    case $((round % 3)) in
      1) order="ferrox arman blood" ;;
      2) order="arman blood ferrox" ;;
      *) order="blood ferrox arman" ;;
    esac
  else
    if ((round % 2 == 1)); then order="ferrox arman"; else order="arman ferrox"; fi
  fi
  for engine in $order; do
    if [ "$engine" = ferrox ]; then
      port="$FERROX_PORT"
      pid="$FERROX_PID"
    elif [ "$engine" = arman ]; then
      port="$ARMAN_PORT"
      pid="$ARMAN_PID"
    else
      port="$BLOOD_PORT"
      pid="$BLOOD_PID"
    fi
    # Each measured flow is preceded by a same-direction warm-up: the edge's connection window and TCP slow start are per direction, so whichever engine is measured first would otherwise carry that cold start alone. The warm-ups' CPU is taken back out.
    before=$(cpu_ticks "$pid")
    warm_ticks=0
    warm_before=$(cpu_ticks "$pid")
    download "$port" "$WORK/warm-dl-$engine.bin" "$WARM_DL_URL" >/dev/null
    warm_ticks=$((warm_ticks + $(cpu_ticks "$pid") - warm_before))
    read -r code bytes seconds <<<"$(download "$port" "$WORK/dl-$engine.bin")"
    if [ "$code" = 0 ] && [ "$bytes" = "$DOWN_BYTES" ]; then
      rate_row "$engine" download "$round" "$bytes" "$seconds"
    else
      echo "foxy-ab($CARRIER): $engine download failed: exit $code, $bytes B" >&2
    fi
    warm_before=$(cpu_ticks "$pid")
    upload "$port" "$WORK/warm.bin" >/dev/null
    warm_ticks=$((warm_ticks + $(cpu_ticks "$pid") - warm_before))
    read -r code bytes seconds <<<"$(upload "$port" "$WORK/payload.bin")"
    if [ "$code" = 0 ] && [ "$bytes" = "$UP_BYTES" ]; then
      rate_row "$engine" upload "$round" "$bytes" "$seconds"
    else
      echo "foxy-ab($CARRIER): $engine upload failed: exit $code, $bytes B" >&2
    fi
    after=$(cpu_ticks "$pid")
    after=$((after - warm_ticks))
    if [ "$engine" = ferrox ]; then
      f_ticks=$((f_ticks + after - before))
    elif [ "$engine" = arman ]; then
      a_ticks=$((a_ticks + after - before))
    else
      b_ticks=$((b_ticks + after - before))
    fi
  done
done

for i in $(seq 1 "$LATENCY_PROBES"); do
  if [ "$HAS_BLOOD" = 1 ]; then
    case $((i % 3)) in
      1) order="ferrox arman blood" ;;
      2) order="arman blood ferrox" ;;
      *) order="blood ferrox arman" ;;
    esac
  else
    if ((i % 2 == 1)); then order="ferrox arman"; else order="arman ferrox"; fi
  fi
  for engine in $order; do
    if [ "$engine" = ferrox ]; then port="$FERROX_PORT"; elif [ "$engine" = arman ]; then port="$ARMAN_PORT"; else port="$BLOOD_PORT"; fi
    read -r ok connect ttfb total <<<"$(probe "$port")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
      "$CARRIER" "$engine" "$i" "$ok" "$connect" "$ttfb" "$total" >>"$PROBES_OUT"
  done
done

same_ip="$SAME_IP"
read -r _ ip_f colo_f_end <<<"$(trace_meta "$FERROX_PORT" "$WORK/ferrox-trace-end.txt" || echo "")"
read -r _ ip_a colo_a_end <<<"$(trace_meta "$ARMAN_PORT" "$WORK/arman-trace-end.txt" || echo "")"
ip_b=""
colo_b_end=""
if [ "$HAS_BLOOD" = 1 ]; then read -r _ ip_b colo_b_end <<<"$(trace_meta "$BLOOD_PORT" "$WORK/blood-trace-end.txt" || echo "")"; fi
if [ -n "$ip_f" ] && [ "$ip_f" != "$IP_F" ]; then
  same_ip=no
  echo "::warning::foxy-ab($CARRIER): ferrox moved from $IP_F to $ip_f during the rounds"
fi
if [ -n "$ip_a" ] && [ "$ip_a" != "$IP_A" ]; then
  same_ip=no
  echo "::warning::foxy-ab($CARRIER): arman moved from $IP_A to $ip_a during the rounds"
fi
if [ -n "$ip_f" ] && [ -n "$ip_a" ] && [ "$ip_f" != "$ip_a" ]; then
  same_ip=no
  echo "::warning::foxy-ab($CARRIER): ferrox exits $ip_f and arman $ip_a after the rounds"
fi
if [ -n "$colo_f" ] && [ -n "$colo_f_end" ] && [ "$colo_f_end" != "$colo_f" ]; then
  same_colo=no
  echo "::warning::foxy-ab($CARRIER): ferrox moved from colo $colo_f to $colo_f_end during the rounds"
fi
if [ -n "$colo_a" ] && [ -n "$colo_a_end" ] && [ "$colo_a_end" != "$colo_a" ]; then
  same_colo=no
  echo "::warning::foxy-ab($CARRIER): arman moved from colo $colo_a to $colo_a_end during the rounds"
fi
if [ "$HAS_BLOOD" = 1 ]; then
  if [ -n "$ip_b" ] && [ "$ip_b" != "$IP_B" ]; then
    same_ip=no
    echo "::warning::foxy-ab($CARRIER): blood moved from $IP_B to $ip_b during the rounds"
  fi
  if [ -n "$ip_b" ] && [ -n "$ip_f" ] && [ "$ip_b" != "$ip_f" ]; then
    same_ip=no
    echo "::warning::foxy-ab($CARRIER): ferrox exits $ip_f and blood $ip_b after the rounds"
  fi
  if [ -n "$ip_b" ] && [ -n "$ip_a" ] && [ "$ip_b" != "$ip_a" ]; then
    same_ip=no
    echo "::warning::foxy-ab($CARRIER): arman exits $ip_a and blood $ip_b after the rounds"
  fi
  if [ -n "$colo_b_end" ] && [ -n "$colo_f_end" ] && [ "$colo_b_end" != "$colo_f_end" ]; then
    same_colo=no
    echo "::warning::foxy-ab($CARRIER): ferrox colo $colo_f_end and blood colo $colo_b_end after the rounds"
  fi
fi
if [ -n "$colo_f_end" ] && [ -n "$colo_a_end" ] && [ "$colo_f_end" != "$colo_a_end" ]; then
  same_colo=no
  echo "::warning::foxy-ab($CARRIER): ferrox colo $colo_f_end and arman colo $colo_a_end after the rounds"
fi

awk -v ip="$same_ip" '{print $0 "\t" ip}' "$GROUP_OUT" >>"$OUT"

f_ms=$((f_ticks * 1000 / HZ))
a_ms=$((a_ticks * 1000 / HZ))
f_rss=$(peak_rss_kib "$FERROX_PID")
a_rss=$(peak_rss_kib "$ARMAN_PID")
printf '%s\tferrox\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CARRIER" "$f_ms" "$f_rss" "$EDGE" "$same_ip" "$IP_F" "$same_colo" "$colo_f" >>"$RES_OUT"
printf '%s\tarman\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CARRIER" "$a_ms" "$a_rss" "$EDGE" "$same_ip" "$IP_A" "$same_colo" "$colo_a" >>"$RES_OUT"
if [ "$HAS_BLOOD" = 1 ]; then
  b_ms=$((b_ticks * 1000 / HZ))
  b_rss=$(peak_rss_kib "$BLOOD_PID")
  printf '%s\tblood\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$CARRIER" "$b_ms" "$b_rss" "$EDGE" "$same_ip" "$IP_B" "$same_colo" "$colo_b_end" >>"$RES_OUT"
  echo "foxy-ab($CARRIER): ferrox cpu ${f_ms}ms rss ${f_rss}KiB, arman cpu ${a_ms}ms rss ${a_rss}KiB, blood cpu ${b_ms}ms rss ${b_rss}KiB on $EDGE (${EDGE_IP}) exit $IP_F (ferrox) / $IP_A (arman) / $IP_B (blood) same_ip=$same_ip same_colo=$same_colo"
else
  echo "foxy-ab($CARRIER): ferrox cpu ${f_ms}ms rss ${f_rss}KiB, arman cpu ${a_ms}ms rss ${a_rss}KiB on $EDGE (${EDGE_IP}) exit $IP_F (ferrox) / $IP_A (arman) same_ip=$same_ip same_colo=$same_colo"
fi
