#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

tier="standard"
out="target/benchmark-matrix"
engines_list=""
repeats=""
bench_bin="target/release/ferrox-bench"
ferrox_bin="target/release/ferrox-app"
only=()
exclude=()
exact=0
gaps=0
probe_only=0
build_only=0
build_engine=""
no_build=0
plan_engines=0
plan_ids=""
ab=0
selftest=0
gool_shards=1
cpu_class="any"
wildcard=""
wildcard_picked=""
all_clients=0
engines_typed=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tier) tier="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --engines) engines_list="$2"; engines_typed=1; shift 2 ;;
    --wildcard) wildcard="$2"; shift 2 ;;
    --wildcard-picked) wildcard_picked="$2"; shift 2 ;;
    --all-clients) all_clients=1; shift ;;
    --repeats) repeats="$2"; shift 2 ;;
    --bench-bin) bench_bin="$2"; shift 2 ;;
    --ferrox-bin) ferrox_bin="$2"; shift 2 ;;
    --only) only+=("$2"); shift 2 ;;
    --exact) exact=1; shift ;;
    --exclude) exclude+=("$2"); shift 2 ;;
    --shards) gool_shards="$2"; shift 2 ;;
    --cpu-class) cpu_class="$2"; shift 2 ;;
    --gaps) gaps=1; shift ;;
    --probe-only) probe_only=1; shift ;;
    --build-only) build_only=1; shift ;;
    --build-engine) build_engine="$2"; shift 2 ;;
    --plan-engines) plan_engines=1; shift ;;
    --plan-ids) plan_ids="$2"; shift 2 ;;
    --no-build) no_build=1; shift ;;
    --ab) ab=1; shift ;;
    --selftest) selftest=1; shift ;;
    *) echo "::error::unknown argument $1" >&2; exit 2 ;;
  esac
done
[[ "$gool_shards" =~ ^[1-9][0-9]*$ ]] || { echo "::error::--shards needs a positive integer, got $gool_shards" >&2; exit 2; }
[[ -z "$wildcard" || "$wildcard" =~ ^[0-9]+$ ]] || { echo "::error::--wildcard needs a non-negative integer, got $wildcard" >&2; exit 2; }
export MATRIX_GOOL_SHARDS="$gool_shards"
case "$tier" in
  smoke | standard | full) ;;
  *) echo "::error::--tier needs smoke, standard or full, got $tier" >&2; exit 2 ;;
esac

pins_file="upstream/pins.toml"
engine_dir="target/parity-engines"
engine_build_dir="${FERROX_ENGINE_BUILD_DIR:-$PWD/.parity-build}"
case "$engine_build_dir" in /*) ;; *) engine_build_dir="$PWD/$engine_build_dir" ;; esac
source "$(dirname "$0")/lib-engines.sh"
source "$(dirname "$0")/lib-matrix.sh"

if [[ -n "$build_engine" ]]; then
  mkdir -p "$engine_dir"
  if ! engine_platform_supported "$build_engine"; then
    note "$build_engine is not wired on this platform yet; skipped"
    exit 0
  fi
  build "$build_engine"
  exit $?
fi

gap_bases=()

# The tier's scenario ids, once, so --gaps can name a filed gap it cannot reach.
tier_ids() {
  scenarios "$tier" | awk '{print $1}'
}

cell_iterations() {
  local iterations="$1"
  if ((iterations > 4)); then
    echo $((iterations / 4))
  else
    echo 1
  fi
}

# The ratio baselines are filed on Linux; another OS publishes the gate's number
# without letting an unfiled baseline decide the job.
matrix_gate_fatal() {
  case "${1:-$(uname -s)}" in
    Linux) return 0 ;;
    *) return 1 ;;
  esac
}

scenario_kept() {
  local id="$1" pattern keep
  if ((gaps)); then
    keep=0
    for pattern in ${gap_bases[@]+"${gap_bases[@]}"}; do
      [[ "$id" == "$pattern" ]] && { keep=1; break; }
    done
    ((keep)) || return 1
  fi
  if ((${#only[@]})); then
    keep=0
    for pattern in "${only[@]}"; do
      if ((exact)); then
        [[ "$id" == "${pattern%%--srv-*}" ]] && { keep=1; break; }
      else
        scenario_matches "$id" "$pattern" && { keep=1; break; }
      fi
    done
    ((keep)) || return 1
  fi
  for pattern in ${exclude[@]+"${exclude[@]}"}; do
    scenario_matches "$id" "$pattern" && return 1
  done
  return 0
}

# A missing xray-core may only be skipped when no selected scenario uses it as reference.
selected_xray_reference() {
  local id traffic connections iterations payload duration_ms
  while read -r id traffic connections iterations payload duration_ms; do
    [[ -n "$id" ]] || continue
    scenario_kept "$id" || continue
    [[ "$(matrix_reference_engine "$id")" == "xray-core" ]] && return 0
  done < <(scenarios "$tier")
  return 1
}

# A scenario skipped before its server loop still names the cells it would have measured, so an
# explicit reference gap is not mistaken for a filter that matched nothing.
skip_scenario_cells() {
  local id="$1" reason="$2" server
  note "skipping $id: $reason"
  for server in "${servers[@]}"; do
    matrix_server_serves "$server" "$id" || continue
    echo "# $id--srv-$server: skipped, $reason" >>"$out/commands.sh"
    cells_skipped=$((cells_skipped + 1))
    skipped_cells+=("$id--srv-$server ($reason)")
  done
}

load_gap_bases() {
  local base
  gap_bases=()
  while IFS= read -r base; do
    [[ -n "$base" ]] && gap_bases+=("$base")
  done < <(filed_gap_bases)
}

# Give a server a bounded grace period to exit on SIGTERM, then terminate and reap it,
# so a wrapper that ignores the signal cannot block the next cell or the summary.
matrix_graceful_stop() {
  local pid="$1" i native
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
      # Only an msys child has a winpid here; a native server has none, and killing
      # the msys pid as a native pid would hit an unrelated image. matrix_stop_server
      # reaps the server image and the udp owner instead.
      native="$(cat "/proc/$pid/winpid" 2>/dev/null || true)"
      if [[ -n "$native" ]]; then
        taskkill.exe //PID "$native" //T //F >/dev/null 2>&1 || true
      fi
      return 0
      ;;
  esac
  kill "$pid" 2>/dev/null || true
  for ((i = 0; i < 20; i++)); do
    kill -0 "$pid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL "$pid" 2>/dev/null || true
  return 0
}

matrix_commit() {
  if [[ -n "${FERROX_MATRIX_COMMIT:-}" ]]; then
    printf '%s\n' "$FERROX_MATRIX_COMMIT"
  else
    git rev-parse HEAD 2>/dev/null || echo 'no git metadata'
  fi
}

selftest_gaps() {
  local base ids unfiled filed unreached=0 failed=0 stubborn started port engine
  load_gap_bases
  ((${#gap_bases[@]})) || { echo "selftest: scripts/leg-gaps.txt files no scenario bases" >&2; return 1; }
  ids="$(scenarios full | awk '{print $1}')"
  for base in "${gap_bases[@]}"; do
    grep -qx "$base" <<<"$ids" || {
      echo "selftest: filed gap $base is not a full-tier scenario" >&2
      unreached=$((unreached + 1))
    }
  done
  ((unreached == 0)) || failed=1
  only=(); exclude=(); gaps=1
  scenario_kept "${gap_bases[0]}" || { echo "selftest: --gaps skipped its own first base" >&2; failed=1; }
  unfiled=""
  for id in $ids; do
    filed=0
    for base in "${gap_bases[@]}"; do
      [[ "$id" == "$base" ]] && filed=1
    done
    ((filed)) || { unfiled="$id"; break; }
  done
  [[ -n "$unfiled" ]] || { echo "selftest: every full-tier base is filed" >&2; failed=1; }
  scenario_kept "$unfiled" && { echo "selftest: --gaps kept $unfiled, a base the file does not file" >&2; failed=1; }
  scenario_kept "${gap_bases[0]}-extra" && { echo "selftest: --gaps matched a neighbour of the base" >&2; failed=1; }
  gaps=0
  only=(vless-raw-down-1)
  scenario_kept vless-raw-down-1 || { echo "selftest: --only stopped matching" >&2; failed=1; }
  scenario_kept vless-raw-down-16 && { echo "selftest: --only matched the down-16 neighbour" >&2; failed=1; }
  only=(vless-raw)
  scenario_kept vless-raw-down-16 || { echo "selftest: --only stopped matching a family" >&2; failed=1; }
  only=(vless-raw-down-8--srv-ferrox)
  scenario_kept vless-raw-down-8 || { echo "selftest: --only refused a cell id with a server suffix" >&2; failed=1; }
  scenario_kept vless-raw-down-16 && { echo "selftest: --only matched a neighbour through a server suffix" >&2; failed=1; }
  only=(vless-raw-down-1 trojan-raw-down-8)
  scenario_kept vless-raw-down-1 || { echo "selftest: --only dropped its first family" >&2; failed=1; }
  scenario_kept trojan-raw-down-8 || { echo "selftest: --only dropped its second family" >&2; failed=1; }
  scenario_kept vmess-raw-down-8 && { echo "selftest: --only kept a family it did not name" >&2; failed=1; }
  only=()
  exclude=(vless-raw-down-1)
  scenario_kept vless-raw-down-16 || { echo "selftest: --exclude took the down-16 neighbour" >&2; failed=1; }
  scenario_kept vless-raw-down-1 && { echo "selftest: --exclude kept its own rung" >&2; failed=1; }
  only=(warp-gool-down-8); exact=1
  scenario_kept warp-gool-down-8 || { echo "selftest: --exact dropped the cell it named" >&2; failed=1; }
  scenario_kept warp-gool-down-8-shard2 && { echo "selftest: --exact matched the sharded sibling" >&2; failed=1; }
  only=(warp-gool-down-8-shard2)
  scenario_kept warp-gool-down-8-shard2 || { echo "selftest: --exact dropped the sharded cell" >&2; failed=1; }
  only=(); exclude=(); exact=0
  matrix_warp_needs_external_reference warp-masque-down-8 \
    || { echo "selftest: a WARP cell no longer needs an external reference" >&2; failed=1; }
  matrix_warp_needs_external_reference masque-down-8 \
    && { echo "selftest: a plain MASQUE cell was taken for a WARP cell" >&2; failed=1; }
  [[ "$(matrix_reference_engine vless-raw-down-8)" == xray-core ]] \
    || { echo "selftest: xray-core stopped being the default reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine hysteria-v1-down-8)" == sing-box ]] \
    || { echo "selftest: Hysteria v1 lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine slipstream-raw-down-8)" == ferrox ]] \
    || { echo "selftest: SlipStream lost its ferrox reference" >&2; failed=1; }
  [[ "$(matrix_slipstream_cell_engines xray-core=a ferrox=b ferrox-splice=c slipstream-rust=d slipstream-anonvector=e)" == $'ferrox=b\nslipstream-rust=d\nslipstream-anonvector=e' ]] \
    || { echo "selftest: SlipStream cell engines kept a non-SlipStream engine" >&2; failed=1; }
  matrix_cell_measures_alone slipstream-raw-down-8 ferrox=b \
    || { echo "selftest: a comparator-less SlipStream cell stopped measuring alone" >&2; failed=1; }
  matrix_cell_measures_alone slipstream-raw-down-8 ferrox=b slipstream-rust=d \
    && { echo "selftest: a SlipStream cell with a comparator was taken for a single-engine measurement" >&2; failed=1; }
  matrix_cell_measures_alone vless-raw-down-8 ferrox=b xray-core=a \
    || { echo "selftest: a non-SlipStream cell stopped using the ordinary comparison path" >&2; failed=1; }
  only=(hysteria-v1-down-8); exact=1
  selected_xray_reference && { echo "selftest: Hysteria was taken for an xray-core reference" >&2; failed=1; }
  only=(slipstream-raw-down-8); exact=1
  selected_xray_reference && { echo "selftest: SlipStream was taken for an xray-core reference" >&2; failed=1; }
  matrix_server_serves ferrox slipstream-raw-down-8 \
    || { echo "selftest: ferrox stopped serving SlipStream" >&2; failed=1; }
  matrix_server_serves xray-core slipstream-raw-down-8 \
    && { echo "selftest: xray-core was taken for a SlipStream server" >&2; failed=1; }
  matrix_udp_carrier slipstream-raw-down-8 \
    || { echo "selftest: SlipStream stopped binding a UDP server port" >&2; failed=1; }
  matrix_engine_skip_reason xray-core slipstream-raw-down-8 client \
    | grep -q "SlipStream" \
    || { echo "selftest: the xray-core SlipStream client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core slipstream-raw-down-8 server \
    | grep -q "SlipStream" \
    || { echo "selftest: the xray-core SlipStream server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ferrox slipstream-raw-down-8 client >/dev/null \
    && { echo "selftest: ferrox stopped acting as a SlipStream client" >&2; failed=1; }
  matrix_server_serves slipstream-rust slipstream-raw-down-8 \
    && { echo "selftest: slipstream-rust was taken for a SlipStream server" >&2; failed=1; }
  matrix_server_serves slipstream-anonvector slipstream-raw-down-8 \
    && { echo "selftest: slipstream-anonvector was taken for a SlipStream server" >&2; failed=1; }
  matrix_engine_skip_reason slipstream-rust slipstream-raw-down-8 client \
    >/dev/null && { echo "selftest: slipstream-rust was skipped as a SlipStream client" >&2; failed=1; }
  matrix_engine_skip_reason slipstream-anonvector slipstream-raw-down-8 client \
    >/dev/null && { echo "selftest: slipstream-anonvector was skipped as a SlipStream client" >&2; failed=1; }
  matrix_engine_skip_reason slipstream-rust slipstream-raw-down-8 server \
    | grep -q "fixed target" \
    || { echo "selftest: the slipstream-rust server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason slipstream-anonvector slipstream-raw-down-8 server \
    | grep -q "fixed target" \
    || { echo "selftest: the slipstream-anonvector server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason slipstream-rust vless-raw-down-8 client \
    | grep -q "SlipStream" \
    || { echo "selftest: the slipstream-rust non-SlipStream skip lost its reason" >&2; failed=1; }
  only=(vless-raw-down-8); exact=1
  selected_xray_reference || { echo "selftest: VLESS stopped requiring an xray-core reference" >&2; failed=1; }
  only=(vless-raw-down-8 hysteria-v1-down-8); exact=1
  selected_xray_reference || { echo "selftest: mixed references stopped requiring xray-core" >&2; failed=1; }
  only=(); exact=0
  [[ "$(matrix_reference_engine anytls-tls-raw-down-8)" == sing-box ]] \
    || { echo "selftest: AnyTLS lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine snell-raw-down-8)" == sing-box ]] \
    || { echo "selftest: Snell lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine tuic-raw-down-8)" == sing-box ]] \
    || { echo "selftest: TUIC lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine juicity-raw-down-8)" == juicity ]] \
    || { echo "selftest: Juicity lost its reference" >&2; failed=1; }
  matrix_server_serves juicity juicity-raw-down-8 \
    || { echo "selftest: the Juicity reference cannot serve Juicity" >&2; failed=1; }
  matrix_engine_skip_reason juicity juicity-raw-down-8 server >/dev/null \
    && { echo "selftest: the Juicity reference server is skipped" >&2; failed=1; }
  matrix_server_serves sing-box juicity-raw-down-8 \
    && { echo "selftest: sing-box was taken for a Juicity server" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason sing-box juicity-raw-down-8 client)" == *"no Juicity client"* ]] \
    || { echo "selftest: the sing-box Juicity client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason juicity juicity-raw-down-8 client >/dev/null \
    && { echo "selftest: the Juicity reference client is skipped" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason juicity vless-raw-down-8 client)" == *"only the Juicity cells"* ]] \
    || { echo "selftest: the Juicity engine ran outside its cells" >&2; failed=1; }
  matrix_engine_skip_reason zray-core juicity-raw-down-8 client >/dev/null \
    && { echo "selftest: the Zray-Core Juicity client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason v2raya juicity-raw-down-8 client >/dev/null \
    && { echo "selftest: the v2rayA Juicity client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason v2raya juicity-raw-udp-8 client \
    | grep -q "no UDP lane" \
    || { echo "selftest: the v2rayA Juicity UDP skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason v2raya juicity-raw-down-8 server \
    | grep -q "cannot serve Juicity" \
    || { echo "selftest: the v2rayA Juicity server skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason v2raya vless-raw-down-8 client)" == *"only the Juicity cells"* ]] \
    || { echo "selftest: v2rayA ran outside its cells" >&2; failed=1; }
  [[ "$(matrix_reference_engine ssh-raw-down-8)" == sing-box ]] \
    || { echo "selftest: SSH lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine sstp-tls-raw-down-8)" == sing-box ]] \
    || { echo "selftest: SSTP lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine warp-masque-down-8)" == aether ]] \
    || { echo "selftest: WARP lost its Aether reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine connect-udp-h1-udp-8)" == ferrox ]] \
    || { echo "selftest: CONNECT-UDP h1 lost its ferrox reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine connect-udp-h2-udp-8)" == ferrox ]] \
    || { echo "selftest: CONNECT-UDP h2 lost its ferrox reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine connect-udp-h3-udp-8)" == ferrox ]] \
    || { echo "selftest: CONNECT-UDP h3 lost its ferrox reference" >&2; failed=1; }
  matrix_udp_carrier connect-udp-h3-udp-8 \
    || { echo "selftest: CONNECT-UDP h3 stopped binding a UDP server port" >&2; failed=1; }
  matrix_udp_carrier connect-udp-h2-udp-8 \
    && { echo "selftest: CONNECT-UDP h2 was taken for a UDP-only carrier" >&2; failed=1; }
  matrix_udp_carrier connect-udp-h1-udp-8 \
    && { echo "selftest: CONNECT-UDP h1 was taken for a UDP-only carrier" >&2; failed=1; }
  matrix_server_serves ferrox connect-udp-h1-udp-8 \
    || { echo "selftest: ferrox stopped serving CONNECT-UDP h1" >&2; failed=1; }
  matrix_server_serves ferrox connect-udp-h2-udp-8 \
    || { echo "selftest: ferrox stopped serving CONNECT-UDP h2" >&2; failed=1; }
  matrix_server_serves ferrox connect-udp-h3-udp-8 \
    || { echo "selftest: ferrox stopped serving CONNECT-UDP h3" >&2; failed=1; }
  for engine in xray-core sing-box ferrox-splice; do
    matrix_server_serves "$engine" connect-udp-h3-udp-8 \
      && { echo "selftest: $engine was taken for a CONNECT-UDP server" >&2; failed=1; }
    matrix_engine_skip_reason "$engine" connect-udp-h3-udp-8 client \
      | grep -q "CONNECT-UDP" \
      || { echo "selftest: $engine lost its CONNECT-UDP client skip" >&2; failed=1; }
    matrix_engine_skip_reason "$engine" connect-udp-h3-udp-8 server \
      | grep -q "CONNECT-UDP server" \
      || { echo "selftest: $engine lost its CONNECT-UDP server skip" >&2; failed=1; }
  done
  matrix_engine_skip_reason ferrox connect-udp-h3-udp-8 client >/dev/null \
    && { echo "selftest: ferrox stopped acting as a CONNECT-UDP client" >&2; failed=1; }
  matrix_engine_skip_reason ferrox connect-udp-h3-udp-8 server >/dev/null \
    && { echo "selftest: ferrox stopped acting as a CONNECT-UDP server" >&2; failed=1; }
  matrix_cell_measures_alone connect-udp-h3-udp-8 ferrox=b \
    || { echo "selftest: CONNECT-UDP stopped measuring alone" >&2; failed=1; }
  for id in connect-udp-h1-udp-8 connect-udp-h2-udp-8 connect-udp-h3-udp-8; do
    grep -qx "$id" <<<"$ids" || { echo "selftest: the full matrix dropped $id" >&2; failed=1; }
    grep -qx "$id" <<<"$(scenarios standard | awk '{print $1}')" \
      || { echo "selftest: the standard matrix dropped $id" >&2; failed=1; }
  done
  [[ "$(matrix_reference_engine vless-http-down-8)" == sing-box ]] \
    || { echo "selftest: v2ray HTTP lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine vless-tls-http-down-8)" == sing-box ]] \
    || { echo "selftest: TLS v2ray HTTP lost its sing-box reference" >&2; failed=1; }
  [[ "$(matrix_reference_engine vmess-http-down-8)" == sing-box ]] \
    || { echo "selftest: VMess v2ray HTTP lost its sing-box reference" >&2; failed=1; }
  only=(vless-http-down-8); exact=1
  selected_xray_reference && { echo "selftest: v2ray HTTP was taken for an xray-core reference" >&2; failed=1; }
  only=(vless-tls-http-h3-down-8); exact=1
  selected_xray_reference && { echo "selftest: v2ray HTTP/3 was taken for an xray-core reference" >&2; failed=1; }
  only=(); exact=0
  matrix_http_carrier snell-obfs-http-raw-down-8 \
    && { echo "selftest: Snell HTTP obfs was taken for the v2ray HTTP carrier" >&2; failed=1; }
  matrix_http_carrier vless-httpupgrade-down-8 \
    && { echo "selftest: HTTPUpgrade was taken for the v2ray HTTP carrier" >&2; failed=1; }
  matrix_http_carrier vless-tls-http-down-8 \
    || { echo "selftest: TLS v2ray HTTP is not the HTTP carrier" >&2; failed=1; }
  matrix_http_carrier vless-tls-http-h3-down-8 \
    || { echo "selftest: v2ray HTTP/3 is not the HTTP carrier" >&2; failed=1; }
  matrix_http_h3_carrier vless-tls-http-down-8 \
    && { echo "selftest: TLS v2ray HTTP/2 was taken for HTTP/3" >&2; failed=1; }
  matrix_http_h3_carrier vless-tls-xhttp-h3-down-8 \
    && { echo "selftest: xHTTP/3 was taken for native v2ray HTTP/3" >&2; failed=1; }
  [[ "$(carrier_of vless-tls-http-h3-down-8)" == tls-http-h3 ]] \
    || { echo "selftest: v2ray HTTP/3 lost its carrier name" >&2; failed=1; }
  matrix_udp_carrier vless-tls-http-h3-down-8 \
    || { echo "selftest: v2ray HTTP/3 is not a UDP carrier" >&2; failed=1; }
  matrix_wireguard_index rxray >/dev/null \
    || { echo "selftest: rxray has no WireGuard client identity" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs wireguard-raw-down-8 client \
    | grep -q "WireGuard" \
    || { echo "selftest: the xray-rs WireGuard skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_scenario_shards warp-gool-down-8)" == 1 ]] \
    || { echo "selftest: an unsharded row reports a shard count" >&2; failed=1; }
  [[ "$(matrix_scenario_shards warp-gool-down-8-shard2)" == 2 ]] \
    || { echo "selftest: a sharded row lost its shard count" >&2; failed=1; }
  [[ "$(MATRIX_GOOL_SHARDS=2 scenarios standard \
    | awk '$1 == "warp-gool-down-8" || $1 == "warp-gool-down-8-shard2" {print $1}' \
    | paste -sd' ' -)" == "warp-gool-down-8 warp-gool-down-8-shard2" ]] \
    || { echo "selftest: --shards did not emit both the baseline and sharded rows" >&2; failed=1; }
  matrix_engine_skip_reason aether warp-gool-down-8-shard2 client \
    | grep -q "one WARP session" \
    || { echo "selftest: aether stayed in a sharded row" >&2; failed=1; }
  matrix_engine_skip_reason aether warp-gool-down-8 client >/dev/null \
    && { echo "selftest: aether was skipped on the unsharded baseline" >&2; failed=1; }
  [[ "$(matrix_reference_engine vless-vision-reality-android-down-8)" == xray-core ]] \
    || { echo "selftest: the Android cell stopped requiring xray-core" >&2; failed=1; }
  matrix_engine_skip_reason openvpn openvpn-tcp-down-8 server >/dev/null \
    && { echo "selftest: openvpn stopped serving OpenVPN cells" >&2; failed=1; }
  matrix_engine_skip_reason openvpn openvpn-tcp-down-8 client >/dev/null \
    && { echo "selftest: openvpn stopped acting as an OpenVPN client" >&2; failed=1; }
  matrix_engine_skip_reason openvpn3 openvpn-tcp-down-8 client >/dev/null \
    && { echo "selftest: openvpn3 stopped acting as an OpenVPN client" >&2; failed=1; }
  matrix_engine_skip_reason ferrox openvpn-tcp-down-8 client >/dev/null \
    && { echo "selftest: ferrox stopped acting as an OpenVPN client" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core openvpn-tcp-down-8 client)" == *"OpenVPN"* ]] \
    || { echo "selftest: xray-core lost its OpenVPN client skip" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core sstp-tls-raw-down-8 client)" == *"SSTP"* ]] \
    || { echo "selftest: xray-core lost its SSTP client skip" >&2; failed=1; }
  matrix_engine_skip_reason sing-box sstp-tls-raw-down-8 server >/dev/null \
    && { echo "selftest: sing-box stopped acting as an SSTP server" >&2; failed=1; }
  matrix_engine_skip_reason ferrox sstp-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: ferrox stopped acting as an SSTP client" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason openvpn vless-raw-down-8 client)" == *"OpenVPN"* ]] \
    || { echo "selftest: openvpn lost its non-OpenVPN skip" >&2; failed=1; }
  [[ "$(matrix_reference_engine ikev2-udp-down-8)" == sing-box ]] \
    || { echo "selftest: IKEv2 lost its sing-box reference" >&2; failed=1; }
  matrix_server_serves ferrox ikev2-udp-down-8 \
    || { echo "selftest: ferrox stopped serving IKEv2" >&2; failed=1; }
  matrix_server_serves sing-box ikev2-udp-down-8 \
    || { echo "selftest: sing-box stopped serving IKEv2" >&2; failed=1; }
  matrix_server_serves xray-core ikev2-udp-down-8 \
    && { echo "selftest: xray-core was taken for an IKEv2 server" >&2; failed=1; }
  matrix_server_serves openvpn ikev2-udp-down-8 \
    && { echo "selftest: openvpn was taken for an IKEv2 server" >&2; failed=1; }
  matrix_server_serves sshd ikev2-udp-down-8 \
    && { echo "selftest: sshd was taken for an IKEv2 server" >&2; failed=1; }
  matrix_udp_carrier ikev2-udp-down-8 \
    || { echo "selftest: plain IKEv2 UDP is not a UDP carrier" >&2; failed=1; }
  matrix_udp_carrier ikev2-udp-encap-down-8 \
    || { echo "selftest: encapsulated IKEv2 UDP is not a UDP carrier" >&2; failed=1; }
  matrix_udp_carrier ikev2-tcp-down-8 \
    && { echo "selftest: IKEv2 over TCP was taken for a UDP carrier" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core ikev2-udp-down-8 client)" == *"IKEv2"* ]] \
    || { echo "selftest: xray-core lost its IKEv2 client skip" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core ikev2-udp-down-8 server)" == *"IKEv2"* ]] \
    || { echo "selftest: xray-core lost its IKEv2 server skip" >&2; failed=1; }
  matrix_engine_skip_reason ferrox ikev2-udp-down-8 client >/dev/null \
    && { echo "selftest: ferrox stopped acting as an IKEv2 client" >&2; failed=1; }
  matrix_engine_skip_reason ferrox ikev2-udp-down-8 server >/dev/null \
    && { echo "selftest: ferrox stopped serving IKEv2" >&2; failed=1; }
  matrix_engine_skip_reason sing-box ikev2-udp-down-8 client >/dev/null \
    && { echo "selftest: sing-box stopped acting as an IKEv2 client" >&2; failed=1; }
  matrix_engine_skip_reason sing-box ikev2-udp-down-8 server >/dev/null \
    && { echo "selftest: sing-box stopped serving IKEv2" >&2; failed=1; }
  export MATRIX_IKEV2_NAT_PORT=24001
  ikev2_config="$(scenario_config ikev2-udp-down-8 24000)"
  grep -q '"protocol": "ikev2-server"' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 server lost its protocol" >&2; failed=1; }
  grep -q '"protocol": "ikev2"' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 client lost its protocol" >&2; failed=1; }
  grep -q '"local_id": "server.test"' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 server lost its identity" >&2; failed=1; }
  grep -q '"local_id": "client.test"' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 client lost its identity" >&2; failed=1; }
  grep -q '"remote_id": "server.test"' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 client lost the server identity" >&2; failed=1; }
  ikev2_plain_client="$(ikev2_client ikev2-udp-down-8 24000)"
  grep -q '"transport": "udp"' <<<"$ikev2_plain_client" \
    || { echo "selftest: plain IKEv2 lost its UDP transport" >&2; failed=1; }
  grep -q '"server_port": 24000' <<<"$ikev2_plain_client" \
    || { echo "selftest: plain IKEv2 lost its main port" >&2; failed=1; }
  grep -q '"nat_traversal_port": 24001' <<<"$ikev2_plain_client" \
    || { echo "selftest: plain IKEv2 lost its NAT port" >&2; failed=1; }
  ikev2_encap_client="$(ikev2_client ikev2-udp-encap-down-8 24000)"
  grep -q '"transport": "udp_encapsulation"' <<<"$ikev2_encap_client" \
    || { echo "selftest: encapsulated IKEv2 lost its transport" >&2; failed=1; }
  grep -q '"server_port": 24001' <<<"$ikev2_encap_client" \
    || { echo "selftest: encapsulated IKEv2 lost its NAT port target" >&2; failed=1; }
  grep -q '"nat_traversal_port"' <<<"$ikev2_encap_client" \
    && { echo "selftest: encapsulated IKEv2 kept a NAT traversal port" >&2; failed=1; }
  ikev2_config="$(scenario_config ikev2-tcp-down-8 24000)"
  grep -q '"tcp_encapsulation": true' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 server lost its TCP encapsulation" >&2; failed=1; }
  grep -q '"tcp_port": 24000' <<<"$ikev2_config" \
    || { echo "selftest: the IKEv2 server lost its TCP port" >&2; failed=1; }
  ikev2_tcp_client="$(ikev2_client ikev2-tcp-down-8 24000)"
  grep -q '"transport": "tcp"' <<<"$ikev2_tcp_client" \
    || { echo "selftest: IKEv2 over TCP lost its transport" >&2; failed=1; }
  grep -q '"server_port": 24000' <<<"$ikev2_tcp_client" \
    || { echo "selftest: IKEv2 over TCP lost its port" >&2; failed=1; }
  grep -q '"nat_traversal_port"' <<<"$ikev2_tcp_client" \
    && { echo "selftest: IKEv2 over TCP kept a NAT traversal port" >&2; failed=1; }
  unset MATRIX_IKEV2_NAT_PORT
  for id in ikev2-udp-down-8 ikev2-udp-encap-down-8 ikev2-tcp-down-8; do
    grep -qx "$id" <<<"$(scenarios standard | awk '{print $1}')" \
      || { echo "selftest: the standard matrix dropped $id" >&2; failed=1; }
  done
  for id in ikev2-udp-up-1 ikev2-udp-duplex-8 ikev2-udp-udp-8 \
    ikev2-udp-encap-up-1 ikev2-tcp-up-1; do
    grep -qx "$id" <<<"$ids" \
      || { echo "selftest: the full matrix dropped $id" >&2; failed=1; }
  done
  [[ "$(matrix_reference_first sing-box xray-core=a ferrox=b xray-core-rust=c sing-box=d)" \
    == $'sing-box=d\nxray-core=a\nferrox=b\nxray-core-rust=c' ]] \
    || { echo "selftest: the selected reference is not first" >&2; failed=1; }
  matrix_engine_skip_reason xray-core warp-masque-down-8 server \
    | grep -q "CONNECT-IP" \
    || { echo "selftest: the xray-core WARP server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core warp-masque-down-8 client \
    | grep -q "no WARP carrier" \
    || { echo "selftest: the xray-core WARP client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core warp-masque-down-8 client \
    | grep -q "ADDRESS_ASSIGN" \
    || { echo "selftest: the Zray-Core WARP client skip lost its reason" >&2; failed=1; }
  matrix_server_serves sing-box tuic-raw-down-8 \
    || { echo "selftest: sing-box stopped serving TUIC" >&2; failed=1; }
  matrix_server_serves sing-box anytls-tls-raw-down-8 \
    || { echo "selftest: sing-box stopped serving AnyTLS" >&2; failed=1; }
  matrix_server_serves sing-box snell-raw-down-8 \
    || { echo "selftest: sing-box stopped serving Snell" >&2; failed=1; }
  matrix_server_serves sing-box vless-http-down-8 \
    || { echo "selftest: sing-box stopped serving v2ray HTTP" >&2; failed=1; }
  matrix_server_serves sing-box vless-tls-http-down-8 \
    || { echo "selftest: sing-box stopped serving TLS v2ray HTTP" >&2; failed=1; }
  matrix_server_serves sing-box vmess-http-down-8 \
    || { echo "selftest: sing-box stopped serving a VMess v2ray HTTP server" >&2; failed=1; }
  matrix_server_serves sing-box vmess-tls-http-down-8 \
    || { echo "selftest: sing-box stopped serving a TLS VMess v2ray HTTP server" >&2; failed=1; }
  matrix_server_serves sing-box trojan-http-down-8 \
    || { echo "selftest: sing-box stopped serving a Trojan v2ray HTTP server" >&2; failed=1; }
  matrix_server_serves sing-box trojan-tls-http-down-8 \
    || { echo "selftest: sing-box stopped serving a TLS Trojan v2ray HTTP server" >&2; failed=1; }
  matrix_server_serves ferrox vless-tls-http-h3-down-8 \
    || { echo "selftest: ferrox stopped serving native v2ray HTTP/3" >&2; failed=1; }
  matrix_server_serves sing-box vless-tls-http-h3-down-8 \
    && { echo "selftest: sing-box was taken for a native v2ray HTTP/3 server" >&2; failed=1; }
  matrix_server_serves xray-core vmess-tls-http-h3-down-8 \
    && { echo "selftest: xray-core was taken for a native v2ray HTTP/3 server" >&2; failed=1; }
  matrix_server_serves sing-box shadowsocks-http-down-8 \
    && { echo "selftest: sing-box was taken for a Shadowsocks v2ray HTTP server" >&2; failed=1; }
  matrix_server_serves sing-box shadowsocks2022-tls-http-down-8 \
    && { echo "selftest: sing-box was taken for a Shadowsocks 2022 v2ray HTTP server" >&2; failed=1; }
  for id in vmess-http-down-8 vmess-tls-http-down-8 trojan-http-down-8 trojan-tls-http-down-8 \
    vless-tls-http-h3-down-8 vless-tls-http-h3-up-1 vless-tls-http-h3-duplex-8 \
    vmess-tls-http-h3-down-8 trojan-tls-http-h3-down-8; do
    grep -qx "$id" <<<"$ids" || { echo "selftest: the full matrix dropped $id" >&2; failed=1; }
  done
  for id in slipstream-raw-down-8 slipstream-raw-up-1 slipstream-raw-duplex-8 slipstream-raw-tcp-latency-1 slipstream-raw-idle-100 slipstream-raw-reconnect-16; do
    grep -qx "$id" <<<"$ids" || { echo "selftest: the full matrix dropped $id" >&2; failed=1; }
  done
  for id in shadowsocks-tls-http-h3-down-8 shadowsocks2022-tls-http-h3-down-8; do
    grep -qx "$id" <<<"$ids" && { echo "selftest: the full matrix kept $id without a reference" >&2; failed=1; }
  done
  for id in shadowsocks-http-down-8 shadowsocks-tls-http-down-8 shadowsocks2022-http-down-8 shadowsocks2022-tls-http-down-8; do
    grep -qx "$id" <<<"$ids" && { echo "selftest: the full matrix kept $id without a reference" >&2; failed=1; }
  done
  grep -qx vless-tls-http-h3-down-8 <<<"$(scenarios standard | awk '{print $1}')" \
    || { echo "selftest: the standard matrix dropped vless-tls-http-h3-down-8" >&2; failed=1; }
  matrix_engine_skip_reason sing-box vless-http-down-8 client >/dev/null \
    && { echo "selftest: the sing-box v2ray HTTP client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox vless-http-down-8 client >/dev/null \
    && { echo "selftest: the ferrox v2ray HTTP client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox vless-tls-http-h3-down-8 client >/dev/null \
    && { echo "selftest: the ferrox native v2ray HTTP/3 client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox vless-tls-http-h3-down-8 server >/dev/null \
    && { echo "selftest: the ferrox native v2ray HTTP/3 server is skipped" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason ferrox-splice vless-tls-http-h3-down-8 client)" == *"default ferrox client only"* ]] \
    || { echo "selftest: the ferrox-splice native v2ray HTTP/3 client skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason sing-box vless-tls-http-h3-down-8 client)" == *"no native HTTP/3 client"* ]] \
    || { echo "selftest: the sing-box native v2ray HTTP/3 client skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core vmess-tls-http-h3-down-8 server)" == *"no native HTTP/3 server"* ]] \
    || { echo "selftest: the xray-core native v2ray HTTP/3 server skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core vless-http-down-8 client)" == *"no v2ray HTTP client"* ]] \
    || { echo "selftest: the xray-core v2ray HTTP client skip lost its reason" >&2; failed=1; }
  [[ "$(matrix_engine_skip_reason xray-core vmess-http-down-8 server)" == *"no v2ray HTTP server"* ]] \
    || { echo "selftest: the xray-core v2ray HTTP server skip lost its reason" >&2; failed=1; }
  matrix_server_serves sing-box sstp-tls-raw-down-8 \
    || { echo "selftest: sing-box stopped serving SSTP" >&2; failed=1; }
  matrix_server_serves ferrox sstp-tls-raw-down-8 \
    || { echo "selftest: ferrox stopped serving SSTP" >&2; failed=1; }
  matrix_server_serves xray-core sstp-tls-raw-down-8 \
    && { echo "selftest: xray-core was taken for an SSTP server" >&2; failed=1; }
  matrix_server_serves sshd ssh-raw-down-8 \
    || { echo "selftest: sshd stopped serving SSH" >&2; failed=1; }
  matrix_server_serves ferrox ssh-raw-down-8 \
    && { echo "selftest: ferrox was taken for an SSH server" >&2; failed=1; }
  matrix_engine_skip_reason xray-core ssh-raw-down-8 client \
    | grep -q "no SSH client" \
    || { echo "selftest: the xray-core SSH client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core snell-raw-down-8 client \
    | grep -q "no Snell client" \
    || { echo "selftest: the xray-core Snell client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core snell-raw-down-8 server \
    | grep -q "Snell server comparators" \
    || { echo "selftest: the Zray-Core Snell server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit snell-raw-down-8 client \
    | grep -q "rejects Snell" \
    || { echo "selftest: the Corduit Snell v4 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit snell-obfs-http-raw-down-8 client \
    | grep -q "rejects Snell" \
    || { echo "selftest: the Corduit Snell obfs skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit snell-v6-raw-down-8 client \
    | grep -q "rejects Snell" \
    || { echo "selftest: the Corduit Snell v6 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust tuic-raw-down-8 client >/dev/null \
    && { echo "selftest: the xray-core-rust TUIC client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason zray-core tuic-raw-down-8 client >/dev/null \
    && { echo "selftest: the Zray-Core TUIC client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason sing-box tuic-raw-down-8 client >/dev/null \
    && { echo "selftest: the sing-box TUIC client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust anytls-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the xray-core-rust AnyTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-hysteria-down-8 client \
    | grep -q "domain" \
    || { echo "selftest: the xray-core-rust VLESS-over-Hysteria skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core anytls-tls-raw-down-8 client \
    | grep -q "AnyTLS v2" \
    || { echo "selftest: the Zray-Core AnyTLS skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason sing-box anytls-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the sing-box AnyTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ours anytls-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the ours AnyTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason aerion anytls-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the Aerion AnyTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs anytls-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the clash-rs AnyTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust anytls-tls-raw-udp-8 client \
    | grep -q "UoT" \
    || { echo "selftest: the xray-core-rust AnyTLS UoT skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason sing-box anytls-tls-raw-udp-8 client >/dev/null \
    && { echo "selftest: the sing-box AnyTLS UoT client against ferrox is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox anytls-tls-raw-mixed-8 client sing-box >/dev/null \
    && { echo "selftest: the ferrox AnyTLS UoT client against sing-box is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ours tuic-raw-down-8 client >/dev/null \
    && { echo "selftest: the ours TUIC client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason aerion shadowsocks-tls-ws-down-8 client \
    | grep -q "raw TCP" \
    || { echo "selftest: the Aerion non-raw Shadowsocks skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours shadowsocks-tls-ws-down-8 client \
    | grep -q "raw TCP" \
    || { echo "selftest: the ours non-raw Shadowsocks skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core shadowsocks-tls-ws-down-8 client \
    | grep -q "raw carrier" \
    || { echo "selftest: the Zray-Core non-raw Shadowsocks skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours vmess-raw-down-8 client \
    | grep -q "no VMess" \
    || { echo "selftest: the ours VMess skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours trojan-raw-down-8 client \
    | grep -q "requires TLS" \
    || { echo "selftest: the ours non-TLS Trojan skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours trojan-reality-raw-down-8 client >/dev/null \
    && { echo "selftest: the ours Trojan REALITY client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ours vless-tls-xhttp-h3-down-8 client >/dev/null \
    && { echo "selftest: the ours VLESS XHTTP H3 client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ours trojan-tls-xhttp-h3-down-8 client \
    | grep -q "HTTP/3" \
    || { echo "selftest: the ours Trojan XHTTP H3 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-tls-xhttp-h2-streamone-mux-down-8 client \
    | grep -q "xmux" \
    || { echo "selftest: the Aerion XHTTP xmux skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs snell-raw-down-8 client \
    | grep -q "no Snell or SSH" \
    || { echo "selftest: the clash-rs Snell skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs ssh-raw-down-8 client \
    | grep -q "no Snell or SSH" \
    || { echo "selftest: the clash-rs SSH skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit ssh-raw-down-8 client \
    | grep -q "no SSH" \
    || { echo "selftest: the Corduit SSH skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray warp-gool-down-8 client \
    | grep -q "WARP profile" \
    || { echo "selftest: the rxray WARP skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray shadowsocks-tls-raw-down-8 client \
    | grep -q "stream layer" \
    || { echo "selftest: the rxray Shadowsocks transport skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray shadowsocks2022-raw-mux-down-8 client \
    | grep -q "Mux.Cool" \
    || { echo "selftest: the rxray Shadowsocks mux skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray trojan-raw-mux-down-8 client \
    | grep -q "Mux.Cool" \
    || { echo "selftest: the rxray Trojan mux skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray vless-raw-mux-down-8 client \
    | grep -q "Mux.Cool" \
    || { echo "selftest: the rxray VLESS mux download skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray vless-kcp-down-8 client ferrox \
    | grep -q "KCP" \
    || { echo "selftest: the rxray KCP skip against ferrox lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray vless-kcp-down-8 client xray-core >/dev/null \
    && { echo "selftest: the rxray KCP client against xray-core is skipped" >&2; failed=1; }
  matrix_engine_skip_reason rxray vless-vision-tls-raw-down-8 client ferrox \
    | grep -q "Vision" \
    || { echo "selftest: the rxray Vision skip against ferrox lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason rxray vless-vision-tls-raw-down-8 client xray-core >/dev/null \
    && { echo "selftest: the rxray Vision client against xray-core is skipped" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-vision-reality-raw-down-8 client xray-core \
    | grep -q "X25519MLKEM768" \
    || { echo "selftest: the Aerion REALITY skip against xray-core lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-vision-reality-raw-down-8 client ferrox >/dev/null \
    && { echo "selftest: the Aerion REALITY client against ferrox is skipped" >&2; failed=1; }
  matrix_engine_skip_reason sing-box vless-vision-reality-firefox-down-8 client xray-core \
    | grep -q "X25519MLKEM768" \
    || { echo "selftest: the sing-box firefox REALITY skip against xray-core lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours vless-vision-reality-safari-down-8 client xray-core \
    | grep -q "X25519MLKEM768" \
    || { echo "selftest: the ours safari REALITY skip against xray-core lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vmess-reality-raw-up-1 client xray-core \
    | grep -q "X25519MLKEM768" \
    || { echo "selftest: the mihomo REALITY skip against xray-core lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vmess-reality-raw-up-1 client ferrox >/dev/null \
    && { echo "selftest: the mihomo REALITY client against ferrox is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-rust vless-grpc-down-8 client ferrox \
    | grep -q "gRPC" \
    || { echo "selftest: the xray-rust gRPC skip against ferrox lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rust vless-grpc-down-8 client xray-core >/dev/null \
    && { echo "selftest: the xray-rust gRPC client against xray-core is skipped" >&2; failed=1; }
  matrix_engine_skip_reason aerion trojan-grpc-down-8 client \
    | grep -q "Trojan" \
    || { echo "selftest: the Aerion Trojan gRPC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion trojan-ws-down-8 client \
    | grep -q "Trojan" \
    || { echo "selftest: the Aerion Trojan WebSocket skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion trojan-xhttp-down-8 client \
    | grep -q "Trojan" \
    || { echo "selftest: the Aerion Trojan XHTTP skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-xhttp-down-8 client \
    | grep -q "XHTTP" \
    || { echo "selftest: the Aerion XHTTP down skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-xhttp-packets-down-8 client >/dev/null \
    && { echo "selftest: the Aerion XHTTP packet-up client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-xhttp-streamup-down-8 client >/dev/null \
    && { echo "selftest: the Aerion XHTTP stream-up client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason sing-box vless-httpupgrade-ed-down-8 client \
    | grep -q "HTTPUpgrade" \
    || { echo "selftest: the sing-box HTTPUpgrade early-data skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours vless-httpupgrade-ed-down-8 client \
    | grep -q "HTTPUpgrade" \
    || { echo "selftest: the ours HTTPUpgrade early-data skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core trojan-tls-xhttp-h3-down-8 client \
    | grep -q "HTTP/3" \
    || { echo "selftest: the Zray-Core XHTTP h3 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core vless-vision-reality-random-down-8 client \
    | grep -q "REALITY" \
    || { echo "selftest: the Zray-Core REALITY random skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core tuic-raw-udp-8 client ferrox \
    | grep -q "TUIC UDP" \
    || { echo "selftest: the Zray-Core TUIC UDP skip against ferrox lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core tuic-raw-udp-8 client sing-box >/dev/null \
    && { echo "selftest: the Zray-Core TUIC UDP client against sing-box is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-httpupgrade-ed-down-8 client xray-core \
    | grep -q "HTTPUpgrade early-data" \
    || { echo "selftest: the xray-core-rust HTTPUpgrade early-data skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-httpupgrade-ed-down-8 client ferrox >/dev/null \
    && { echo "selftest: the xray-core-rust HTTPUpgrade early-data client against ferrox is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust tuic-raw-udp-8 client \
    | grep -q "TUIC UDP" \
    || { echo "selftest: the xray-core-rust TUIC UDP skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-reality-grpc-down-8 client \
    | grep -q "REALITY-gRPC" \
    || { echo "selftest: the xray-core-rust REALITY-gRPC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-xhttp-streamup-down-8 client \
    | grep -q "stream-up" \
    || { echo "selftest: the xray-core-rust XHTTP stream-up skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-xhttp-streamone-down-8 client xray-core \
    | grep -q "stream-one" \
    || { echo "selftest: the xray-core-rust XHTTP stream-one skip against xray-core lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core-rust vless-xhttp-streamone-down-8 client ferrox >/dev/null \
    && { echo "selftest: the xray-core-rust XHTTP stream-one client against ferrox is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs masque-down-8 client \
    | grep -q "no MASQUE" \
    || { echo "selftest: the xray-rs MASQUE skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs hysteria-v1-down-8 client \
    | grep -q "no Hysteria" \
    || { echo "selftest: the xray-rs Hysteria v1 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-hysteria-down-8 client \
    | grep -q "no Hysteria" \
    || { echo "selftest: the xray-rs VLESS-over-Hysteria skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion hysteria-v1-down-8 client \
    | grep -q "Hysteria2, not Hysteria v1" \
    || { echo "selftest: the Aerion Hysteria v1 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason aerion vless-hysteria-down-8 client \
    | grep -q "VLESS-over-Hysteria" \
    || { echo "selftest: the Aerion VLESS-over-Hysteria skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ours hysteria-v1-down-8 client \
    | grep -q "adapter does not map" \
    || { echo "selftest: the ours Hysteria v1 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-tls-raw-down-8 client \
    | grep -q "self-signed" \
    || { echo "selftest: the xray-rs TLS verification skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-raw-down-8 client >/dev/null \
    && { echo "selftest: the xray-rs VLESS raw client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-reality-raw-down-8 client \
    | grep -q "REALITY" \
    || { echo "selftest: the xray-rs REALITY skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vmess-raw-down-8 client \
    | grep -q "VMess" \
    || { echo "selftest: the xray-rs VMess raw skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vmess-ws-down-8 client \
    | grep -q "VMess" \
    || { echo "selftest: the xray-rs non-raw VMess skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs trojan-raw-down-8 client >/dev/null \
    && { echo "selftest: the xray-rs Trojan raw client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs shadowsocks-raw-down-8 client \
    | grep -q "does not encrypt" \
    || { echo "selftest: the xray-rs Shadowsocks skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-xhttp-streamone-down-8 client \
    | grep -q "XHTTP" \
    || { echo "selftest: the xray-rs XHTTP stream-one skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-xhttp-packets-down-8 client \
    | grep -q "XHTTP" \
    || { echo "selftest: the xray-rs XHTTP packet-up skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-xhttp-down-8 client \
    | grep -q "XHTTP" \
    || { echo "selftest: the xray-rs XHTTP down skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-grpc-down-8 client \
    | grep -q "gRPC" \
    || { echo "selftest: the xray-rs gRPC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-encryption-raw-down-8 client \
    | grep -q "encryption" \
    || { echo "selftest: the xray-rs VLESS encryption skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-rs vless-raw-mux-down-8 client \
    | grep -q "never wires it" \
    || { echo "selftest: the xray-rs mux skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core tuic-raw-down-8 client \
    | grep -q "no TUIC client" \
    || { echo "selftest: the xray-core TUIC client skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason zray-core tuic-raw-down-8 server \
    | grep -q "TUIC server comparators" \
    || { echo "selftest: the Zray-Core TUIC server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core vless-vision-reality-edge-down-8 server \
    | grep -q "edge, ios and random" \
    || { echo "selftest: the xray-core edge REALITY server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason xray-core vless-vision-reality-ios-down-8 server >/dev/null \
    || { echo "selftest: the xray-core ios REALITY server skip is missing" >&2; failed=1; }
  matrix_engine_skip_reason xray-core vless-vision-reality-random-down-8 server >/dev/null \
    || { echo "selftest: the xray-core random REALITY server skip is missing" >&2; failed=1; }
  matrix_engine_skip_reason xray-core vless-vision-reality-randomized-down-8 server \
    | grep -q "randomized" \
    || { echo "selftest: the randomized vision cell is not skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox vless-vision-reality-edge-down-8 server >/dev/null \
    && { echo "selftest: the ferrox edge server is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox-splice vless-raw-down-8 client >/dev/null \
    && { echo "selftest: the ferrox splice client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason ferrox-splice vmess-raw-down-8 client \
    | grep -q "no VLESS outbound" \
    || { echo "selftest: the ferrox splice VMess skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason ferrox-splice vless-raw-down-8 server \
    | grep -q "not a server" \
    || { echo "selftest: the ferrox splice server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-down-8 client \
    | grep -q "first client write" \
    || { echo "selftest: the clash-rs VLESS download skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-up-1 client >/dev/null \
    && { echo "selftest: the clash-rs VLESS upload client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-duplex-8 client >/dev/null \
    && { echo "selftest: the clash-rs VLESS duplex client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-idle-100 client \
    | grep -q "first client write" \
    || { echo "selftest: the clash-rs VLESS held-open skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-setup-1k client \
    | grep -q "first client write" \
    || { echo "selftest: the clash-rs VLESS setup skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs shadowsocks-raw-down-8 client \
    | grep -q "first client write" \
    || { echo "selftest: the clash-rs Shadowsocks download skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs shadowsocks-raw-up-1 client >/dev/null \
    && { echo "selftest: the clash-rs Shadowsocks upload client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs shadowsocks2022-raw-down-8 client \
    | grep -q "first client write" \
    || { echo "selftest: the clash-rs Shadowsocks 2022 download skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs shadowsocks2022-raw-duplex-8 client >/dev/null \
    && { echo "selftest: the clash-rs Shadowsocks 2022 duplex client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-kcp-down-8 client \
    | grep -q "KCP" \
    || { echo "selftest: the clash-rs KCP skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs trojan-raw-down-8 client \
    | grep -q "Trojan" \
    || { echo "selftest: the clash-rs plain-Trojan skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-down-8 server \
    | grep -q "client-only" \
    || { echo "selftest: the clash-rs server skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vless-tls-raw-down-8 client >/dev/null \
    && { echo "selftest: the corduit VLESS TLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason corduit vless-tls-raw-up-1 client \
    | grep -q "upload-only" \
    || { echo "selftest: the corduit VLESS upload skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vless-raw-down-8 client \
    | grep -q "raw TCP with TLS" \
    || { echo "selftest: the corduit plain-VLESS skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vmess-ws-down-8 client >/dev/null \
    && { echo "selftest: the corduit VMess WebSocket client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason corduit vless-tls-grpc-down-8 client \
    | grep -q "gRPC" \
    || { echo "selftest: the corduit gRPC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit shadowsocks2022-raw-down-8 client \
    | grep -q "2017" \
    || { echo "selftest: the corduit Shadowsocks 2022 skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-raw-mux-down-8 client \
    | grep -q "Mux.Cool" \
    || { echo "selftest: the clash-rs Mux.Cool skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit shadowsocks-raw-mux-down-8 client \
    | grep -q "Mux.Cool" \
    || { echo "selftest: the corduit Mux.Cool skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs trojan-quic-down-8 client \
    | grep -q "QUIC" \
    || { echo "selftest: the clash-rs QUIC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vmess-quic-down-8 client \
    | grep -q "QUIC" \
    || { echo "selftest: the corduit QUIC skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs trojan-ws-down-8 client \
    | grep -q "TLS raw" \
    || { echo "selftest: the clash-rs plain-Trojan WebSocket skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-reality-xhttp-down-8 client \
    | grep -q "xhttp" \
    || { echo "selftest: the clash-rs REALITY xhttp skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs http-raw-down-8 client \
    | grep -q "HTTP" \
    || { echo "selftest: the clash-rs HTTP outbound skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason clash-rs vless-vision-reality-firefox-down-8 client \
    | grep -q "fingerprint" \
    || { echo "selftest: the clash-rs REALITY preset skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit trojan-reality-raw-down-8 client \
    | grep -q "REALITY handshake" \
    || { echo "selftest: the corduit Trojan REALITY skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vmess-reality-raw-down-8 client \
    | grep -q "REALITY" \
    || { echo "selftest: the corduit VMess REALITY skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit vless-vision-tls-raw-down-8 client \
    | grep -q "Vision" \
    || { echo "selftest: the corduit Vision skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason corduit http-raw-down-8 client \
    | grep -q "HTTP" \
    || { echo "selftest: the corduit HTTP outbound skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vless-tls-raw-up-1 server \
    | grep -q "client-only" \
    || { echo "selftest: the mihomo server-role skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vless-xhttp-down-8 client \
    | grep -q "xhttp" \
    || { echo "selftest: the mihomo xhttp skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo http-raw-down-8 client \
    | grep -q "HTTP" \
    || { echo "selftest: the mihomo HTTP outbound skip lost its reason" >&2; failed=1; }
  matrix_engine_skip_reason mihomo shadowtls-tls-raw-down-8 client ferrox >/dev/null \
    && { echo "selftest: the mihomo ShadowTLS client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vmess-reality-raw-up-1 client >/dev/null \
    && { echo "selftest: the mihomo VMess REALITY client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason mihomo trojan-reality-raw-up-1 client >/dev/null \
    && { echo "selftest: the mihomo Trojan REALITY client is skipped" >&2; failed=1; }
  matrix_engine_skip_reason mihomo vless-reality-raw-down-8 client \
    | grep -q "first client write" \
    || { echo "selftest: the mihomo VLESS lazy-header skip lost its reason" >&2; failed=1; }
  # A server that ignores SIGTERM must not hold the matrix open past the grace period.
  bash -c 'trap "" TERM; sleep 60' & stubborn=$!
  started=$SECONDS
  { matrix_graceful_stop "$stubborn"; wait "$stubborn"; } 2>/dev/null || true
  ((SECONDS - started <= 4)) || { echo "selftest: a SIGTERM-ignoring server held the stop past its grace period" >&2; failed=1; }
  [[ "$(cell_iterations 2048)" == 512 && "$(cell_iterations 8)" == 2 \
    && "$(cell_iterations 1)" == 1 ]] \
    || { echo "selftest: the A/B byte divisor is not a quarter with a floor of one" >&2; failed=1; }
  [[ "$(FERROX_MATRIX_COMMIT=abc123 matrix_commit)" == abc123 ]] \
    || { echo "selftest: a base arm cannot label its own commit" >&2; failed=1; }
  for port in "$(matrix_srvport)" "$(matrix_udp_srvport)" "$(matrix_tcp_udp_srvport)"; do
    [[ "$port" =~ ^[0-9]+$ ]] && ((port >= 20000 && port <= 45000)) \
      || { echo "selftest: a server port left the 20000-45000 band ($port)" >&2; failed=1; }
  done
  if ! matrix_gate_fatal Linux; then
    echo "selftest: the Linux gate is not fatal" >&2; failed=1
  fi
  if matrix_gate_fatal Darwin || matrix_gate_fatal MINGW64_NT-10.0; then
    echo "selftest: a non-Linux gate is fatal without a filed baseline" >&2; failed=1
  fi
  ((failed == 0)) || return 1
  echo "run-benchmark-matrix selftest: ${#gap_bases[@]} filed gap(s), selection exact, stop bounded"
}

if ((selftest)); then
  selftest_gaps
  exit $?
fi

# The clients a normal run leaves out. The wildcard adds the measured strongest
# of them; --all-clients adds the whole set for a run that refreshes the ranks.
optional_clients=(zray-core xray-rs rxray ours aerion clash-rs corduit shar-core)
slipstream_clients=(slipstream-rust slipstream-anonvector)

engine_in_list() {
  local want="$1" have
  for have in ${engines_list//,/ }; do
    [[ "${have%%=*}" == "$want" ]] && return 0
  done
  return 1
}

append_engine() {
  local want="$1"
  engine_in_list "$want" && return 0
  engines_list="${engines_list:+$engines_list,}$want"
}

resolve_wildcard() {
  local want="$1" picked=0 engine _ratio _basis
  (( want > 0 )) || return 0
  [[ -f scripts/bench-wildcard.tsv ]] || return 0
  while read -r engine _ratio _basis; do
    [[ -z "$engine" || "$engine" == \#* ]] && continue
    engine_in_list "$engine" && continue
    engine_platform_supported "$engine" || continue
    append_engine "$engine"
    wildcard_picked="${wildcard_picked:+$wildcard_picked,}$engine"
    note "wildcard: adding $engine (measured fastest outside the default set)"
    picked=$((picked + 1))
    (( picked >= want )) && break
  done <scripts/bench-wildcard.tsv
  (( picked )) || note "wildcard: no measured candidate is buildable; run --all-clients to refresh scripts/bench-wildcard.tsv"
}

resolve_engine_list() {
  if [[ -z "$engines_list" ]]; then
    if [[ "$tier" == "smoke" ]]; then
      engines_list="ferrox,ferrox-splice,xray-core,xray-core-rust,sing-box"
    else
      engines_list="ferrox,ferrox-splice,xray-core,aether,xray-core-rust,sing-box,xray-rust,mihomo,concord,openvpn,openvpn3,slipstream-rust,slipstream-anonvector,juicity,v2raya"
    fi
  fi
  if ((all_clients)); then
    for engine in "${optional_clients[@]}" "${slipstream_clients[@]}"; do append_engine "$engine"; done
  elif [[ -n "$wildcard" ]]; then
    resolve_wildcard "$wildcard"
  elif [[ "$engines_typed" == 0 && "$tier" != "smoke" ]]; then
    resolve_wildcard 1
  fi
  if [[ -z "$repeats" ]]; then
    if [[ "$tier" == "full" ]]; then repeats=5; else repeats=3; fi
  fi
}

plan_label_in() {
  local want="$1" have
  shift
  for have in "$@"; do
    [[ "$have" == "$want" ]] && return 0
  done
  return 1
}

plan_client_usable() {
  local label="$1" id="$2" server="$3"
  if [[ "$id" == wireguard-kernel-* ]]; then
    [[ "$label" == ferrox ]]
    return
  fi
  matrix_engine_skip_reason "$label" "$id" client "$server" >/dev/null && return 1
  if [[ "$label" == aether ]]; then
    [[ "$id" == wireguard-raw-* ]] && return 1
    [[ "$id" == masque-* && "$server" != ferrox ]] && return 1
  fi
  return 0
}

plan_server_usable() {
  local label="$1" id="$2"
  case "$label" in
    ferrox | xray-core | sing-box | openvpn | juicity) ;;
    *) return 1 ;;
  esac
  matrix_server_serves "$label" "$id" || return 1
  matrix_engine_skip_reason "$label" "$id" server >/dev/null && return 1
  return 0
}

plan_needed_engines() {
  local entry label id server reference_engine shard_count needs_reference
  local plan_labels="" needed="" serving cell_labels seen="" out=""
  local -a ids=()
  resolve_engine_list
  for entry in ${engines_list//,/ }; do
    label="${entry%%=*}"
    [[ "$label" != "$entry" ]] || label="$entry"
    plan_labels="${plan_labels:+$plan_labels }$label"
  done
  if [[ -n "$plan_ids" ]]; then
    local line
    while IFS= read -r line; do
      for id in $line; do
        [[ -n "$id" ]] && ids+=("$id")
      done
    done <<<"$plan_ids"
  else
    ((gaps)) && load_gap_bases
    while read -r id _; do
      [[ -n "$id" ]] || continue
      scenario_kept "$id" && ids+=("$id")
    done < <(scenarios "$tier")
  fi
  for id in ${ids[@]+"${ids[@]}"}; do
    serving=""
    for label in ferrox xray-core sing-box openvpn juicity; do
      plan_label_in "$label" $plan_labels || continue
      plan_server_usable "$label" "$id" && serving="${serving:+$serving }$label"
    done
    if [[ "$id" == ssh-* ]]; then serving="${serving:+$serving }sshd"; fi
    [[ -n "$serving" ]] || continue
    shard_count="$(matrix_scenario_shards "$id")"
    needs_reference=1
    if [[ "$id" == slipstream-* ]]; then needs_reference=0; fi
    if [[ "$id" == connect-udp-* ]]; then needs_reference=0; fi
    if [[ "$id" == warp-* ]] && (( shard_count > 1 )); then needs_reference=0; fi
    if matrix_http_h3_carrier "$id"; then needs_reference=0; fi
    reference_engine="$(matrix_reference_engine "$id")"
    if [[ "$id" == hysteria-v1-* ]]; then
      plan_label_in sing-box $plan_labels || continue
      plan_label_in ferrox $plan_labels || continue
      cell_labels="sing-box ferrox"
    else
      cell_labels="$plan_labels"
    fi
    if (( needs_reference )) && ! plan_label_in "$reference_engine" $cell_labels; then
      continue
    fi
    for server in $serving; do
      if (( needs_reference )) && ! plan_client_usable "$reference_engine" "$id" "$server"; then
        continue
      fi
      [[ "$server" == sshd ]] || needed="${needed:+$needed }$server"
      for label in $cell_labels; do
        plan_client_usable "$label" "$id" "$server" || continue
        needed="${needed:+$needed }$label"
      done
    done
  done
  for label in $needed; do
    case " $seen " in *" $label "*) continue ;; esac
    seen="${seen:+$seen }$label"
    out="${out:+$out,}$label"
  done
  printf '%s\n' "$out"
}

main() {
mkdir -p "$out" "$engine_dir"
[[ -f "$pins_file" ]] || fail "$pins_file is missing; refusing to guess a comparator"

if ((gaps)); then
  load_gap_bases
  ((${#gap_bases[@]})) || fail "scripts/leg-gaps.txt files no scenario bases; --gaps would run nothing"
  ids="$(tier_ids)"
  local base reached=0
  for base in "${gap_bases[@]}"; do
    if grep -qx "$base" <<<"$ids"; then
      reached=$((reached + 1))
    else
      echo "::warning::--gaps: $base is filed but not a $tier scenario; it is not measured here" >&2
    fi
  done
  ((reached)) || fail "--gaps: no filed gap is in tier $tier; use --tier full"
fi

resolve_engine_list

note "building the harness driver"
if ((no_build)); then
  note "skipping the build: binaries are handed over, not rebuilt"
else
  build_log="$(mktemp)"
  if ! cargo build --locked --release -p ferrox-bench -p ferrox-app >"$build_log" 2>&1; then
    tail -80 "$build_log" >&2
    rm -f "$build_log"
    fail "the harness driver did not build"
  fi
  rm -f "$build_log"
fi
bench_bin="$(built "$bench_bin")" || fail \
  "no executable at $bench_bin(.exe) after the build above"
ferrox_bin="$(built "$ferrox_bin")" || fail \
  "no executable at $ferrox_bin(.exe) after the build above"

engine_list="${engines_list//,/ }"
built=()
skipped=()
for entry in $engine_list; do
  label="${entry%%=*}"
  source="${entry#*=}"
  [[ "$label" != "$entry" ]] || label="$source"
  if ! engine_platform_supported "$label"; then
    skipped+=("$label (not wired on this platform yet)")
    continue
  fi
  if [[ "$label" == "ferrox" || "$label" == "ferrox-splice" ]]; then
    path="$ferrox_bin"
  elif [[ "$source" == /* ]]; then
    path="$source"
  else
    build_log="$(mktemp)"
    if path="$(build "$source" 2>"$build_log")"; then
      rm -f "$build_log"
    else
      echo "::warning::could not build $label from its pin on this host; log:" >&2
      cat "$build_log" >&2 || true
      rm -f "$build_log"
      skipped+=("$label (could not be built from its pin on this host)")
      continue
    fi
  fi
  [[ -x "$path" ]] || {
    echo "::warning::$label built at $path but it is not executable; ls:" >&2
    ls -la "$path" "$(dirname "$path")" >&2 || true
    skipped+=("$label ($path is not executable)")
    continue
  }
  built+=("$label=$path")
done
{
  echo "engines built: ${built[*]:-<none>}" >&2
  echo "engines skipped: ${skipped[*]:-<none>}" >&2
} || true
ordered=()
for want in xray-core ferrox ferrox-splice aether xray-core-rust zray-core xray-rs rxray ours aerion sing-box xray-rust clash-rs mihomo concord corduit shar-core slipstream-rust slipstream-anonvector openvpn openvpn3 juicity v2raya; do
  for have in ${built[@]+"${built[@]}"}; do
    [[ "${have%%=*}" == "$want" ]] && ordered+=("$have")
  done
done
for have in ${built[@]+"${built[@]}"}; do
  seen=0
  for want in ${ordered[@]+"${ordered[@]}"}; do [[ "$want" == "$have" ]] && seen=1; done
  [[ "$seen" == "0" ]] && ordered+=("$have")
done
engines=(${ordered[@]+"${ordered[@]}"})
build_engine_args() {
  engine_args=()
  local have label shape dialect
  for have in "$@"; do
    label="${have%%=*}"
    engine_args+=(--engine "$have")
    shape="$(config_arg_for "$label")"
    [[ "$shape" == "long" ]] || engine_args+=(--config-arg "$label=$shape")
    dialect="$(dialect_for "$label")"
    [[ "$dialect" == "xray" ]] || engine_args+=(--dialect "$label=$dialect")
  done
}
xray_requested=0
for entry in $engine_list; do
  label="${entry%%=*}"
  [[ "$label" != "$entry" ]] || label="$entry"
  [[ "$label" == xray-core ]] && xray_requested=1
done
if ((xray_requested)); then
  [[ "${engines[0]%%=*}" == "xray-core" ]] || fail "no xray-core reference: a comparison without one is not a comparison"
elif (( ! build_only )) && selected_xray_reference; then
  fail "no xray-core reference: a comparison without one is not a comparison"
fi
ferrox_present=0
for have in "${engines[@]}"; do [[ "${have%%=*}" == "ferrox" ]] && ferrox_present=1; done
[[ "$ferrox_present" == "1" ]] || fail "no ferrox engine: the matrix gates nothing without it"


manifest() {
  local rustc_line rustc_file
  rustc_file="$(dirname "$ferrox_bin")/matrix-rustc.txt"
  if [[ -f "$rustc_file" ]]; then
    rustc_line="$(tr '\n' ' ' < "$rustc_file")"
  else
    rustc_line="$({ rustc -vV 2>/dev/null || true; } | tr '\n' ' ')"
  fi
  {
    echo "tier: $tier"
    echo "date: $(date -u +%F)"
    echo "runner: $(runner_slug)"
    echo "host: $(uname -a)"
    echo "cpu: $(cpu_model)"
    echo "memory: $(memory_total)"
    echo "load: $(load_average)"
    echo "kernel: $(uname -sr)"
    echo "cpus: $(cpu_count)"
    echo "rustc: ${rustc_line:-no rustc toolchain}"
    echo "go: $(go version 2>/dev/null || echo 'no go toolchain')"
    echo "repeats: $repeats"
    ((${#only[@]})) && echo "only: ${only[*]}"
    ((${#exclude[@]})) && echo "exclude: ${exclude[*]}"
    ((probe_only)) && echo "probe-only: true"
    ((build_only)) && echo "build-only: true"
    ((ab)) && echo "ab: quarter-bytes"
    ((gaps)) && echo "gaps: ${gap_bases[*]}"
    [[ -z "$wildcard_picked" ]] || echo "wildcard: $wildcard_picked"
    echo "commit: $(matrix_commit)"
    echo "run: ${GITHUB_RUN_ID:-local}"
    echo "attempt: ${GITHUB_RUN_ATTEMPT:-1}"
    echo "event: ${GITHUB_EVENT_NAME:-local}"
    echo "ref: ${GITHUB_REF:-local}"
    echo "image: ${ImageOS:-unknown} ${ImageVersion:-}"
    for have in "${engines[@]}"; do
      label="${have%%=*}"
      echo "engine $label: ${have#*=} sha256=$(python3 -c 'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "${have#*=}") mib=$(python3 -c 'import os,sys;print(f"{os.path.getsize(sys.argv[1]) / 1048576:.1f}")' "${have#*=}")"
    done
    for pin in xray-core openvpn openvpn3 xray-core-rust sing-box xray-rust mihomo concord aether clash-rs corduit zray-core juicity v2raya xray-rs rxray ours aerion shar-core slipstream-rust slipstream-anonvector; do
      echo "pin $pin: $(pin_of "$pin")"
    done
  } >"$out/manifest.txt"
}

runner_slug() {
  local sys machine
  sys="$(uname -s)"
  machine="$(uname -m)"
  case "$sys" in
    Linux) sys="linux" ;;
    Darwin) sys="macos" ;;
    MINGW* | MSYS* | CYGWIN*) sys="windows" ;;
    *) sys="unknown" ;;
  esac
  case "$machine" in
    x86_64 | amd64) machine="x86_64" ;;
    arm64 | aarch64) machine="aarch64" ;;
  esac
  echo "$sys-$machine"
}

cpu_vendor() {
  case "$(cpu_model)" in
    *Intel*) echo intel ;;
    *AMD*) echo amd ;;
    *Apple*) echo apple ;;
    *) echo any ;;
  esac
}

cpu_model() {
  if [[ -f /proc/cpuinfo ]]; then
    grep -m1 "model name" /proc/cpuinfo | cut -d: -f2 | xargs || echo "unknown"
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n machdep.cpu.brand_string 2>/dev/null || echo "unknown"
  else
    echo "unknown"
  fi
}

memory_total() {
  if [[ -f /proc/meminfo ]]; then
    grep -m1 MemTotal /proc/meminfo | awk '{print $2 " " $3}'
  elif command -v sysctl >/dev/null 2>&1; then
    echo "$((($(sysctl -n hw.memsize 2>/dev/null || echo 0) + 512) / 1048576)) MiB"
  else
    echo "unknown"
  fi
}

load_average() {
  if [[ -f /proc/loadavg ]]; then
    cut -d' ' -f1-3 /proc/loadavg
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n vm.loadavg 2>/dev/null || echo "unknown"
  else
    echo "unknown"
  fi
}

cpu_count() {
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu 2>/dev/null || echo "unknown"
  else
    echo "unknown"
  fi
}

status=0
cells_run=0
cells_skipped=0
cells_reported=()
cells_failed=()
skipped_cells=()

manifest
if ((build_only)); then
  echo "build-only: engines built, no cell configs written"
  exit 0
fi
rm -rf "$out/cells"
mkdir -p "$out/cells"
{
  echo "# Replay: tier $tier on $(date -u +%FT%TZ)"
  echo "# engines: ${engines[*]}"
  ((${#only[@]})) && echo "# only: ${only[*]}"
  ((${#exclude[@]})) && echo "# exclude: ${exclude[*]}"
  ((probe_only)) && echo "# probe-only: configs written, no traffic moved"
  ((gaps)) && echo "# gaps: only the cells filed in scripts/leg-gaps.txt"
} >"$out/commands.sh"

engine_path() {
  local have
  for have in "${engines[@]}"; do
    [[ "${have%%=*}" == "$1" ]] && { printf '%s\n' "${have#*=}"; return 0; }
  done
  return 1
}

# The server side of a cell needs only its inbound and a direct outbound: the proxy outbound is
# the client's, and leaving it first would send the server's own traffic back into itself.
matrix_split_config() {
  python3 - "$1" "$2" "$3" "$4" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
outbounds = doc.get("outbounds", [])
direct = [o for o in outbounds if o.get("tag") == "direct" or o.get("protocol") in ("freedom", "direct")]
proxy = [o for o in outbounds if o not in direct]
ready = {"tag": "matrix-ready", "protocol": "socks", "listen": "127.0.0.1",
         "port": int(sys.argv[4]), "settings": {"auth": "noauth", "udp": False}}
server_tags = {o.get("tag") for o in direct}
routing = doc.get("routing") or {}
rules = [r for r in routing.get("rules", []) if r.get("outboundTag") in server_tags]
server = {"inbounds": doc.get("inbounds", []) + [ready],
          "outbounds": direct or [{"tag": "direct", "protocol": "freedom", "settings": {}}]}
if "openvpn_server" in doc:
    server["openvpn_server"] = doc["openvpn_server"]
if rules:
    server["routing"] = {k: v for k, v in routing.items() if k not in ("rules", "balancers")}
    server["routing"]["rules"] = rules
json.dump(server, open(sys.argv[2], "w"), indent=2)
json.dump({"outbounds": proxy}, open(sys.argv[3], "w"), indent=2)
PY
}

# xray-rust rejects the CA file and verify certificate the other Xray dialects take; the pin it
# does read is the same one the certificate minted in the ignored target tree produces.
matrix_rust_client_config() {
  python3 - "$1" "$2" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for outbound in doc.get("outbounds", []):
    stream = outbound.get("streamSettings") or {}
    for key in ("tlsSettings", "realitySettings"):
        section = stream.get(key)
        if isinstance(section, dict):
            section.pop("caCertFile", None)
            section.pop("certificates", None)
            if stream.get("network") == "hysteria":
                section.pop("alpn", None)
json.dump(doc, open(sys.argv[2], "w"), indent=2)
PY
}

# xray-core-rust reads AnyTLS and TUIC through its own settings shape: AnyTLS is flat,
# TUIC carries an insecure switch per server, and neither reads the matrix's
# certificate files. The handshake still names the certificate's host.
matrix_xray_core_rust_config() {
  python3 - "$1" "$2" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for outbound in doc.get("outbounds", []):
    protocol = outbound.get("protocol")
    settings = outbound.get("settings") or {}
    server = (settings.get("servers") or [settings])[0]
    if protocol == "anytls":
        outbound["settings"] = {
            "server": server.get("address") or server.get("server"),
            "server_port": server.get("port") or server.get("server_port"),
            "sni": "carrier.test",
            "insecure": True,
            "password": server.get("password", ""),
        }
    elif protocol == "tuic":
        server.setdefault("server_name", "carrier.test")
        server["insecure"] = True
json.dump(doc, open(sys.argv[2], "w"), indent=2)
PY
}

# An MSYS pid is not a Windows pid: the sampler opens the process natively, so translate once.
matrix_native_pid() {
  local native
  native=$(cat "/proc/$1/winpid" 2>/dev/null) && [ -n "$native" ] || \
    native=$(ps -W 2>/dev/null | awk -v pid="$1" '$1 == pid { print $4; exit }')
  [ -n "$native" ] || native="$1"
  printf '%s' "$native"
}

matrix_start_server() {
  local label="$1" bin="$2" config="$3" logdir="$4"
  local -a args=()
  server_bin="$bin"
  case "$(config_arg_for "$label")" in
    long) args=(run -config "$config") ;;
    short) args=(run -c "$config") ;;
    positional) args=(run "$config") ;;
    dash-c) args=(-c "$config") ;;
  esac
  "$bin" "${args[@]}" >>"$logdir/server.log" 2>&1 &
  server_pid=$!
}

# The SSH cells are served by the host's sshd so the client is measured against the
# reference implementation it must interoperate with, not a second copy of itself.
matrix_start_sshd() {
  local logdir="$1" port="$2" bin dir
  case "$logdir" in
    /*) dir="$logdir/sshd" ;;
    *) dir="$PWD/$logdir/sshd" ;;
  esac
  mkdir -p "$dir"
  ssh-keygen -t ed25519 -f "$dir/hostkey" -N '' -q
  {
    echo "Port $port"
    echo "ListenAddress 127.0.0.1"
    echo "HostKey $dir/hostkey"
    echo "PidFile $dir/sshd.pid"
    echo "UsePAM no"
    echo "PasswordAuthentication no"
    echo "KbdInteractiveAuthentication no"
    echo "PubkeyAuthentication yes"
    echo "AuthorizedKeysFile $dir/authorized_keys"
    echo "StrictModes no"
    echo "AllowUsers $MATRIX_SSH_USER"
    echo "AllowTcpForwarding yes"
    echo "GatewayPorts no"
    echo "PermitOpen any"
    echo "PrintMotd no"
    echo "LogLevel VERBOSE"
  } >"$dir/sshd_config"
  cp "$MATRIX_SSH_KEY.pub" "$dir/authorized_keys"
  chmod 600 "$dir/authorized_keys"
  bin="$(command -v sshd || true)"
  [[ -n "$bin" ]] || bin=/usr/sbin/sshd
  server_bin="$bin"
  "$bin" -D -f "$dir/sshd_config" -E "$dir/sshd.log" >>"$logdir/server.log" 2>&1 &
  server_pid=$!
}

matrix_wait_tcp() {
  python3 - "$1" "$2" <<'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
deadline = time.time() + 20
while time.time() < deadline:
    try:
        socket.create_connection((host, port), timeout=0.2).close()
        sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.exit(1)
PY
}

matrix_wait_udp() {
  python3 - "$1" "$2" <<'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
deadline = time.time() + 10
while time.time() < deadline:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((host, port))
    except OSError:
        probe.close()
        sys.exit(0)
    probe.close()
    time.sleep(0.05)
sys.exit(1)
PY
}

# taskkill asks Windows to terminate the server; the UDP socket can outlive the
# request, so wait for the port itself before the next server reuses it.
matrix_wait_udp_free() {
  python3 - "$1" "$2" <<'PY'
import socket, sys, time
host, port = sys.argv[1], int(sys.argv[2])
deadline = time.time() + 10
while time.time() < deadline:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.bind((host, port))
        sys.exit(0)
    except OSError:
        time.sleep(0.05)
    finally:
        probe.close()
sys.exit(1)
PY
}

server_pid=""
matrix_stop_udp_port=""
matrix_stop_server() {
  [[ -n "$server_pid" ]] || return 0
  local image owners owner pwsh list stop_port
  local -a images=(ferrox-app ferrox xray-core xray-core-rust sing-box aether mihomo juicity-server-bin juicity-client-bin v2raya-bin sshd)
  matrix_graceful_stop "$server_pid"
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) ;;
    *) wait "$server_pid" 2>/dev/null || true ;;
  esac
  case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
      pwsh="$(command -v powershell.exe || command -v powershell || true)"
      list="$(IFS=,; printf '%s' "${images[*]}")"
      # The msys pid is not the native pid and the client image can outlive the
      # server, so reap every engine image before the next cell reuses the port.
      if [[ -n "$pwsh" ]]; then
        "$pwsh" -NoProfile -NonInteractive -Command \
          "Get-Process -Name $list -ErrorAction SilentlyContinue | Stop-Process -Force" \
          >/dev/null 2>&1 || true
      else
        for image in "${images[@]}"; do
          taskkill.exe //IM "$image.exe" //F >/dev/null 2>&1 || true
        done
      fi
      owners=""
      for stop_port in ${matrix_stop_udp_port:-}; do
        if [[ -n "$pwsh" ]]; then
          owners="$owners $("$pwsh" -NoProfile -NonInteractive -Command \
            "(Get-NetUDPEndpoint -LocalPort ${stop_port} -ErrorAction SilentlyContinue).OwningProcess" \
            2>/dev/null | tr -d '\r' | awk 'NF {print $1}')"
        else
          owners="$owners $(netstat.exe -ano -p UDP 2>/dev/null \
            | tr -d '\r' | awk -v p=":${stop_port}\$" '$2 ~ p {print $NF}')"
        fi
      done
      owners="$(printf '%s\n' $owners | awk 'NF' | sort -u)"
      if [[ -n "$owners" ]]; then
        if [[ -n "$pwsh" ]]; then
          for owner in $owners; do
            [[ "$owner" =~ ^[0-9]+$ ]] || continue
            "$pwsh" -NoProfile -NonInteractive -Command \
              "Stop-Process -Id $owner -Force -ErrorAction SilentlyContinue" \
              >/dev/null 2>&1 || true
          done
        else
          for owner in $owners; do
            [[ "$owner" =~ ^[0-9]+$ ]] || continue
            taskkill.exe //PID "$owner" //F >/dev/null 2>&1 || true
          done
        fi
      fi
      for stop_port in ${matrix_stop_udp_port:-}; do
        matrix_wait_udp_free 127.0.0.1 "$stop_port" || true
      done
      wait "$server_pid" 2>/dev/null || true
      {
        echo "stop pid=$server_pid native=$(matrix_native_pid "$server_pid") bin=${server_bin:-} udp=${matrix_stop_udp_port:-} pwsh=${pwsh:-none} images=$list owners=${owners:-}"
      } >>"${celldir:-${out:-/tmp}}/stop.log" 2>/dev/null || true
      ;;
  esac
  matrix_stop_udp_port=""
  server_pid=""
}
trap 'matrix_stop_server' EXIT
trap 'matrix_stop_server; exit 124' INT TERM

servers=()
serve_ssh=0
for want in ferrox xray-core sing-box openvpn juicity; do
  if engine_path "$want" >/dev/null; then servers+=("$want"); fi
done
((${#servers[@]})) || fail "no server engine: the grid needs ferrox or xray-core"
if [[ "$(uname -s)" != MINGW* && "$(uname -s)" != MSYS* && "$(uname -s)" != CYGWIN* ]] \
  && command -v ssh-keygen >/dev/null 2>&1 \
  && { command -v sshd >/dev/null 2>&1 || [[ -x /usr/sbin/sshd ]]; }; then
  mkdir -p "$out/ssh"
  case "$out" in
    /*) export MATRIX_SSH_KEY="$out/ssh/clientkey" ;;
    *) export MATRIX_SSH_KEY="$PWD/$out/ssh/clientkey" ;;
  esac
  export MATRIX_SSH_USER="$(id -un)"
  [[ -f "$MATRIX_SSH_KEY" ]] || ssh-keygen -t ed25519 -f "$MATRIX_SSH_KEY" -N '' -q
  servers+=(sshd)
  serve_ssh=1
fi
if [[ "$(uname -s)" == Linux ]] && engine_path openvpn >/dev/null \
  && scenarios "$tier" | awk '$1 ~ /^openvpn-/ { found = 1 } END { exit !found }'; then
  case "$out" in
    /*) export MATRIX_OPENVPN_PKI="$out/openvpn-pki" ;;
    *) export MATRIX_OPENVPN_PKI="$PWD/$out/openvpn-pki" ;;
  esac
  export MATRIX_OPENVPN_SINK=10.8.0.1
  python3 scripts/run-openvpn.py pki "$MATRIX_OPENVPN_PKI" || fail "could not mint the OpenVPN matrix PKI"
fi
echo "servers: ${servers[*]}" >>"$out/commands.sh"

while read -r id traffic connections iterations payload duration_ms; do
  [[ -n "$id" ]] || continue
  if ((ab)); then
    iterations="$(cell_iterations "$iterations")"
  fi
  if ! scenario_kept "$id"; then
    echo "# $id: skipped by --only/--exclude" >>"$out/commands.sh"
    continue
  fi
  if [[ "$id" == ssh-* ]] && (( serve_ssh == 0 )); then
    skip_scenario_cells "$id" "this host has no sshd to serve the SSH fixture"
    continue
  fi
  if [[ "$id" == openvpn-* ]] && ! engine_path openvpn >/dev/null; then
    skip_scenario_cells "$id" "this host has no official OpenVPN server (Linux-only)"
    continue
  fi
  if [[ "$id" == openvpn-* ]] && ! engine_path openvpn3 >/dev/null; then
    skip_scenario_cells "$id" "this host has no official OpenVPN 3 client (Linux-only)"
    continue
  fi
  if [[ "$id" == ikev2-* ]] && ! engine_path sing-box >/dev/null; then
    skip_scenario_cells "$id" "IKEv2 needs sing-box as its reference"
    continue
  fi
  note "cell $id ($traffic $connections flows)"
  shard_count="$(matrix_scenario_shards "$id")"
  if [[ "$id" == hysteria-v1-* ]] && ! engine_path sing-box >/dev/null; then
    skip_scenario_cells "$id" "Hysteria v1 needs sing-box as its reference"
    continue
  fi
  if [[ "$id" == slipstream-* ]] && ! engine_path ferrox >/dev/null; then
    skip_scenario_cells "$id" "SlipStream cells need ferrox as their server and it is not selected"
    continue
  fi
  if matrix_warp_needs_external_reference "$id" && (( shard_count == 1 )) \
    && ! engine_path aether >/dev/null; then
    skip_scenario_cells "$id" "no external WARP reference on this host"
    continue
  fi
  gool_sharded=0
  if [[ "$id" == warp-gool-* ]] && (( shard_count > 1 )); then
    gool_sharded=1
  fi
  cell_engines=(${engines[@]+"${engines[@]}"})
  if [[ "$id" == slipstream-* ]]; then
    slipstream_engines=()
    while IFS= read -r have; do
      slipstream_engines+=("$have")
    done < <(matrix_slipstream_cell_engines "${cell_engines[@]}")
    cell_engines=("${slipstream_engines[@]}")
  fi
  if [[ "$id" == hysteria-v1-* ]]; then
    cell_engines=("sing-box=$(engine_path sing-box)" "ferrox=$(engine_path ferrox)")
  fi
  reference_engine="$(matrix_reference_engine "$id")"
  needs_reference=1
  if [[ "$id" == slipstream-* ]]; then
    needs_reference=0
  fi
  if [[ "$id" == connect-udp-* ]]; then
    needs_reference=0
  fi
  if [[ "$id" == warp-* ]] && (( shard_count > 1 )); then
    needs_reference=0
  fi
  if matrix_http_h3_carrier "$id"; then
    needs_reference=0
  fi
  reference_first=()
  while IFS= read -r have; do
    reference_first+=("$have")
  done < <(matrix_reference_first "$reference_engine" "${cell_engines[@]}")
  cell_engines=("${reference_first[@]}")
  build_engine_args "${cell_engines[@]}"
  for server in "${servers[@]}"; do
    matrix_server_serves "$server" "$id" || continue
    if skip_reason="$(matrix_engine_skip_reason "$server" "$id" server)"; then
      note "skipping $id on $server: $skip_reason"
      echo "# $id--srv-$server: skipped, $skip_reason" >>"$out/commands.sh"
      cells_skipped=$((cells_skipped + 1))
      skipped_cells+=("$id--srv-$server ($skip_reason)")
      continue
    fi
    cell="$id--srv-$server"
    celldir="$out/cells/$cell"
    rm -rf "$celldir"
    mkdir -p "$celldir"
    # A fresh port per server keeps a lingering windows socket from failing the
    # next variant's bind; the client is rebuilt against this variant's port.
    ikev2_nat_port=""
    if [[ "$id" == ikev2-* ]]; then
      if matrix_udp_carrier "$id"; then
        ikev2_ports="$(matrix_ikev2_ports udp)" || {
          cells_failed+=("$cell (could not allocate the IKEv2 ports)")
          status=1
          continue
        }
      else
        ikev2_ports="$(matrix_ikev2_ports tcp)" || {
          cells_failed+=("$cell (could not allocate the IKEv2 ports)")
          status=1
          continue
        }
      fi
      srvport="${ikev2_ports%% *}"
      ikev2_nat_port="${ikev2_ports##* }"
    elif (( gool_sharded )); then
      srvport="$(matrix_udp_srvport_range "$shard_count")"
    elif [[ "$id" == shadowsocks-* || "$id" == shadowsocks2022-* ]]; then
      srvport="$(matrix_tcp_udp_srvport)"
    elif matrix_udp_carrier "$id"; then
      srvport="$(matrix_udp_srvport)"
    else
      srvport="$(matrix_srvport)"
    fi || {
      cells_failed+=("$cell (could not allocate a server port)")
      status=1
      continue
    }
    readyport="$(matrix_srvport)" || {
      cells_failed+=("$cell (could not allocate a readiness port)")
      status=1
      continue
    }
    if [[ "$id" == openvpn-* ]]; then
      readyport="$srvport"
      export MATRIX_OPENVPN_PORT="$srvport" FERROX_BENCH_SINK_IP="${MATRIX_OPENVPN_SINK:-10.8.0.1}"
    else
      unset MATRIX_OPENVPN_PORT FERROX_BENCH_SINK_IP
    fi
    if [[ "$id" == ikev2-* ]]; then
      export MATRIX_IKEV2_NAT_PORT="$ikev2_nat_port"
    else
      unset MATRIX_IKEV2_NAT_PORT
    fi
    coverport=""
    if [[ "$id" == *reality* || "$id" == shadowtls-* ]]; then
      coverport="$(matrix_srvport)" || {
        cells_failed+=("$cell (could not allocate a cover port)")
        status=1
        continue
      }
      if [[ "$id" == *reality* ]]; then
        export MATRIX_REALITY_DEST="127.0.0.1:$coverport"
      else
        unset MATRIX_REALITY_DEST
      fi
    else
      unset MATRIX_REALITY_DEST
    fi
    innerport=""
    if [[ "$id" == shadowtls-* ]]; then
      innerport="$(matrix_srvport)" || {
        cells_failed+=("$cell (could not allocate a ShadowTLS inner port)")
        status=1
        continue
      }
    elif matrix_nested_carrier "$id"; then
      if (( gool_sharded )); then
        innerport="$(matrix_udp_srvport_range "$shard_count")"
      else
        innerport="$(matrix_udp_srvport)"
      fi || {
        cells_failed+=("$cell (could not allocate an inner server port)")
        status=1
        continue
      }
    fi
    config="$(scenario_config "$id" "$srvport" "$coverport" "$innerport" "$shard_count" "$readyport")" || {
      cells_failed+=("$cell (unknown scenario)")
      status=1
      continue
    }
    echo "$config" >"$celldir/engine-config.json"
    matrix_split_config "$celldir/engine-config.json" "$celldir/server.json" "$celldir/client.json" "$readyport" || {
      cells_failed+=("$cell (could not split the config)")
      status=1
      continue
    }
    client_args=(--outbound-config "$(cat "$celldir/client.json")")
    # A reference that cannot serve this cell has no co-resident twin, so the memory row prices
    # each client's own charge instead of charging ferrox for the binary its server shares.
    if matrix_engine_skip_reason "$reference_engine" "$id" server >/dev/null \
      || { [[ "$id" == slipstream-* ]] && ! matrix_cell_measures_alone "$id" "${cell_engines[@]}"; }; then
      client_args+=(--reference-client-only)
    fi
    reference_seen=0
    reference_skipped=""
    for have in ${cell_engines[@]+"${cell_engines[@]}"}; do
      label="${have%%=*}"
      if skip_reason="$(matrix_engine_skip_reason "$label" "$id" client "$server")"; then
        client_args+=(--skip-engine-for "$label=$skip_reason")
        [[ "$label" == "$reference_engine" ]] && reference_skipped="$skip_reason"
        continue
      fi
      if [[ "$label" == aether && "$id" == masque-* && "$server" != ferrox ]]; then
        client_args+=(--skip-engine-for "aether=Aether's cf-connect-ip dialect is served by ferrox in this matrix")
        [[ "$label" == "$reference_engine" ]] && reference_skipped="Aether's cf-connect-ip dialect is served by ferrox in this matrix"
        continue
      fi
      if [[ "$label" == aether && "$id" == wireguard-raw-* ]]; then
        client_args+=(--skip-engine-for "aether=aether's handshake advances the server's WireGuard replay state and stalls the next engine")
        [[ "$label" == "$reference_engine" ]] && reference_skipped="aether's handshake advances the server's WireGuard replay state and stalls the next engine"
        continue
      fi
      [[ "$label" == "$reference_engine" ]] && reference_seen=1
      if [[ "$id" == wireguard-raw-* ]]; then
        wg_json="$(wireguard_client "$srvport" "$label")" || {
          cells_failed+=("$cell (could not mint the WireGuard client for $label)")
          status=1
          continue 2
        }
        wg_config="{\"outbounds\":[{$wg_json}]}"
        printf '%s' "$wg_config" >"$celldir/client-wg-$label.json" || {
          cells_failed+=("$cell (could not write the WireGuard client for $label)")
          status=1
          continue 2
        }
        [[ "$label" == sing-box ]] || \
          client_args+=(--outbound-config-for "$label=$wg_config")
      fi
      # Only an engine with its own WireGuard identity takes a per-engine WARP config.
      if [[ "$id" == warp-gool-* && "$label" != sing-box ]] \
        && matrix_wireguard_index "$label" >/dev/null 2>&1; then
        if [[ "$id" == warp-gool-classic-* ]]; then
          gool_json="$(warp_classic_client_settings "$srvport" "$innerport" "$label" "$shard_count")" || {
            cells_failed+=("$cell (could not mint the gool-classic client for $label)")
            status=1
            continue 2
          }
        else
          gool_json="$(warp_gool_client_settings "$srvport" "$innerport" "$label" "$shard_count")" || {
            cells_failed+=("$cell (could not mint the gool client for $label)")
            status=1
            continue 2
          }
        fi
        gool_config="{\"outbounds\":[{$gool_json}]}"
        printf '%s' "$gool_config" >"$celldir/client-gool-$label.json" || {
          cells_failed+=("$cell (could not write the gool client for $label)")
          status=1
          continue 2
        }
        client_args+=(--outbound-config-for "$label=$gool_config")
      fi
      case "$label" in
        ferrox-splice)
          # The default ferrox client copies; this lane names the splice relay as its own row,
          # so both implementations are measured against the same server.
          splice_client="$(python3 - "$celldir/client.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for outbound in doc.get("outbounds", []):
    if outbound.get("protocol") == "vless":
        outbound["relay"] = "splice"
print(json.dumps(doc, separators=(",", ":")))
PY
)"
          client_args+=(--outbound-config-for "ferrox-splice=$splice_client")
          ;;
        sing-box)
          if [[ "$id" == wireguard-raw-* ]]; then
            python3 scripts/xray-to-singbox.py \
              "$celldir/client-wg-sing-box.json" "$celldir/client-sing-box.json" || {
              cells_failed+=("$cell (could not translate the WireGuard client for sing-box)")
              status=1
              continue 2
            }
          else
            python3 scripts/xray-to-singbox.py \
              "$celldir/client.json" "$celldir/client-sing-box.json" || {
              cells_failed+=("$cell (could not translate the client config for sing-box)")
              status=1
              continue 2
            }
          fi
          client_args+=(--outbound-config-for "sing-box=$(cat "$celldir/client-sing-box.json")")
          ;;
        xray-core-rust)
          matrix_xray_core_rust_config \
            "$celldir/client.json" "$celldir/client-xray-core-rust.json" || {
            cells_failed+=("$cell (could not shape the AnyTLS/TUIC client for xray-core-rust)")
            status=1
            continue 2
          }
          client_args+=(--outbound-config-for \
            "xray-core-rust=$(cat "$celldir/client-xray-core-rust.json")")
          ;;
        xray-rust)
          matrix_rust_client_config \
            "$celldir/client.json" "$celldir/client-xray-rust.json" || {
            cells_failed+=("$cell (could not strip the TLS fixture for xray-rust)")
            status=1
            continue 2
          }
          client_args+=(--outbound-config-for "xray-rust=$(cat "$celldir/client-xray-rust.json")")
          ;;
      esac
    done
    if (( needs_reference )) && [[ "$reference_seen" == 0 || -n "$reference_skipped" ]]; then
      reason="${reference_skipped:-the $reference_engine reference is not built for this cell}"
      note "skipping $cell: no usable $reference_engine reference: $reason"
      echo "# $cell: skipped, no usable $reference_engine reference: $reason" >>"$out/commands.sh"
      cells_skipped=$((cells_skipped + 1))
      skipped_cells+=("$cell (no usable $reference_engine reference: $reason)")
      continue
    fi
    server_config="$celldir/server.json"
    if [[ "$server" == "sing-box" ]]; then
      python3 scripts/xray-to-singbox.py --server \
        "$celldir/server.json" "$celldir/server-sing-box.json" || {
        cells_failed+=("$cell (could not translate the server config for sing-box)")
        status=1
        continue
      }
      server_config="$celldir/server-sing-box.json"
    fi
    if ((probe_only)); then
      cells_run=$((cells_run + 1))
      {
        echo "# $cell: $traffic $connections flows, $iterations x $payload B, $repeats repeats (probe only)"
        echo "# server: ${server_config#"$out/"} ; client: cells/$cell/client.json"
      } >>"$out/commands.sh"
      continue
    fi
    if [[ "$server" == sshd ]]; then
      matrix_stop_udp_port=""
      matrix_start_sshd "$celldir" "$srvport"
      if ! matrix_wait_tcp 127.0.0.1 "$srvport" || ! kill -0 "$server_pid" 2>/dev/null; then
        cells_failed+=("$cell (sshd never listened on $srvport)")
        status=1
        {
          echo "=== $cell: sshd did not become ready; sshd.log (last 40 lines) ==="
          tail -n 40 "$celldir/sshd/sshd.log" 2>/dev/null || true
        } >&2
        matrix_stop_server
        continue
      fi
    else
      server_bin="$(engine_path "$server")"
      matrix_stop_udp_port=""
      matrix_udp_carrier "$id" && matrix_stop_udp_port="$srvport"
      if [[ "$id" == ikev2-* ]]; then
        matrix_stop_udp_port="$srvport $ikev2_nat_port"
      fi
      matrix_start_server "$server" "$server_bin" "$server_config" "$celldir"
      if ! matrix_wait_tcp 127.0.0.1 "$readyport" || ! kill -0 "$server_pid" 2>/dev/null; then
        cells_failed+=("$cell (server $server never listened on $readyport)")
        status=1
        {
          echo "=== $cell: $server did not become ready; server.log (last 40 lines) ==="
          tail -n 40 "$celldir/server.log" 2>/dev/null || true
        } >&2
        matrix_stop_server
        continue
      fi
    fi
    if { matrix_udp_carrier "$id" || [[ "$id" == ikev2-* ]]; } \
      && ! matrix_wait_udp 127.0.0.1 "$srvport"; then
      echo "::warning::$cell: $server has not bound udp/$srvport yet; the harness will say if it cannot carry" >&2
    fi
    if [[ "$id" == ikev2-* ]] && ! matrix_wait_udp 127.0.0.1 "$ikev2_nat_port"; then
      echo "::warning::$cell: $server has not bound udp/$ikev2_nat_port yet; the harness will say if it cannot carry" >&2
    fi
    perf_pid=""
    client_perf_pid=""
    client_sched_pid=""
    profiling=""
    if [[ -n "${PROFILE_DIR:-}" && "$server" == "${PROFILE_SERVER:-ferrox}" ]]; then
      profiling=1
      mkdir -p "$PROFILE_DIR"
      perf record -F 997 -g --call-graph fp -p "$server_pid" \
        -o "$PROFILE_DIR/$cell.perf.data" -- sleep 600 &
      perf_pid=$!
      sleep 1
    fi
    vendor="$cpu_class"
    [[ "$vendor" == "any" ]] && vendor="$(cpu_vendor)"
    printf '%s\n' "$vendor" >"$celldir/cpu-vendor"
    single_engine_args=()
    if (( needs_reference == 0 )) \
      && matrix_cell_measures_alone "$id" "${cell_engines[@]}"; then
      single_engine_args+=(--allow-single-engine)
    fi
    bench_cmd=(env RUST_BACKTRACE=full "$bench_bin" "${engine_args[@]}"
      "${single_engine_args[@]}"
      --traffic "$traffic" --connections "$connections"
      --iterations "$iterations" --payload-size "$payload"
      --duration-ms "${duration_ms:-0}"
      --tcp-latency-iterations "$iterations"
      --repeats "$repeats"
      --server-pid "$(matrix_native_pid "$server_pid")"
      --keep-going
      "${client_args[@]}"
      --output-dir "$celldir/runs"
      --scenario "$cell"
      --comparator-baseline scripts/comparator-gaps.txt
      --cpu-vendor "$vendor"
      --json-report "$celldir/cell.json")
    # `panic = "abort"` turns a panic into a bare `exit 134`; the backtrace names the frame the fault left behind.
    if [[ -n "$profiling" ]]; then
      # The client engine is a fresh child per repeat, so a pid attach misses all but one; a system-wide window for the cell catches whichever repeat is live, filtered by comm at report time.
      "${bench_cmd[@]}" >>"$celldir/stdout.log" 2>&1 &
      bench_pid=$!
      perf record -F 997 -g --call-graph fp -a \
        -o "$PROFILE_DIR/$cell.cli.perf.data" -- sleep 600 &
      client_perf_pid=$!
      # Per-comm scheduler hops: a software context-switches counter, sampled once per switch,
      # because this perf rejects tracepoint data but reads its own software-event files.
      perf record -e context-switches -a -c 1 \
        -o "$PROFILE_DIR/$cell.cli.sched.data" -- sleep 600 &
      client_sched_pid=$!
      if wait "$bench_pid"; then code=0; else code=$?; fi
    else
      if "${bench_cmd[@]}" >>"$celldir/stdout.log" 2>&1; then code=0; else code=$?; fi
    fi
    if ((code == 0)); then
      cells_run=$((cells_run + 1))
    elif ((code == 1)) && ! matrix_gate_fatal; then
      cells_reported+=("$cell (gate reported, not fatal on $(uname -s))")
      echo "::notice::$cell: the process gate reported a deficit; no $(uname -s) baseline is filed, so the cell publishes without deciding the job" >&2
    else
      cells_failed+=("$cell (exit $code)")
      status=1
      # A failed cell's bench output and engine stderr are files the job never reads; echo the panic back into the log.
      {
        echo "=== $cell failed (exit $code): $celldir/stdout.log (last 40 lines) ==="
        tail -n 40 "$celldir/stdout.log" 2>/dev/null || true
        echo "=== $cell: panic frames in engine stderr ==="
        grep -rhE "panicked at|panic:|memory allocation|index out of bounds|attempt to .* zero|stack overflow" \
          "$celldir/runs" 2>/dev/null | sort -u | head -20 || true
      } >&2
    fi
    if [[ -n "$perf_pid" ]]; then
      kill -INT "$perf_pid" 2>/dev/null || true
      wait "$perf_pid" 2>/dev/null || true
    fi
    if [[ -n "$client_perf_pid" ]]; then
      kill -INT "$client_perf_pid" 2>/dev/null || true
      wait "$client_perf_pid" 2>/dev/null || true
    fi
    if [[ -n "$client_sched_pid" ]]; then
      kill -INT "$client_sched_pid" 2>/dev/null || true
      wait "$client_sched_pid" 2>/dev/null || true
    fi
    matrix_stop_server
    {
      echo "# $cell: $traffic $connections flows, $iterations x $payload B, $repeats repeats"
      echo "# server: $server at ${server_config#"$out/"} ; client: $celldir/client.json"
      echo "# server port: $srvport, ready port: $readyport (allocated per cell; see lib-matrix.sh)"
      echo "# report: cells/$cell/cell.json"
    } >>"$out/commands.sh"
  done
done < <(scenarios "$tier")

{
  echo "cells run: $cells_run"
  echo "cells skipped: $cells_skipped"
  echo "cells reported: ${#cells_reported[@]}"
  echo "cells failed: ${#cells_failed[@]}"
  for f in "${cells_reported[@]+"${cells_reported[@]}"}"; do echo "reported: $f"; done
  for f in "${cells_failed[@]+"${cells_failed[@]}"}"; do echo "failed: $f"; done
  for s in "${skipped_cells[@]+"${skipped_cells[@]}"}"; do echo "skipped: $s"; done
  for s in "${skipped[@]+"${skipped[@]}"}"; do echo "skipped engine: $s"; done
  [[ -z "$wildcard_picked" ]] || echo "wildcard: $wildcard_picked"
} | tee "$out/summary.txt" >&2
if ((cells_run == 0 && cells_skipped == 0 && ${#cells_reported[@]} == 0)); then
  echo "::error::no cells ran or skipped; the filters matched nothing, so this is not a passing run" >&2
  status=1
fi
return "$status"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  if ((plan_engines)); then
    plan_needed_engines
    exit $?
  fi
  main "$@"
  exit "$?"
fi
