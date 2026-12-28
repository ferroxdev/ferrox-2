#!/usr/bin/env bash

UUID="f47ac10b-58cc-4372-a567-0e02b2c3d479"
PASSWORD="matrix-secret"
SS_PASSWORD="matrix-shadowsocks-password"
SS2022_PASSWORD="MDEyMzQ1Njc4OUFCQ0RFRg=="
HYSTERIA_AUTH="matrix-hysteria-auth"
HYSTERIA_V1_OBFS="matrix-hysteria-v1-xplus"
ANYTLS_PASSWORD="matrix-anytls-password"
SNELL_PSK="matrix-snell-psk-0123456789"
TUIC_PASSWORD="matrix-tuic-password"
JUICITY_PASSWORD="matrix-juicity-password"
SHADOWTLS_PASSWORD="matrix-shadowtls-password"
SSTP_USERNAME="matrix-sstp-user"
SSTP_PASSWORD="matrix-sstp-password"
IKEV2_PSK="matrix-ikev2-shared-key"
IKEV2_SERVER_ID="server.test"
IKEV2_CLIENT_ID="client.test"
IKEV2_ADDRESS="10.9.0.1/24"
CONNECT_UDP_PASS="a.eyJleHAiOjQwMDAwMDAwMDB9.b"
VLESS_ENC_CLIENT="mlkem768x25519plus.native.1rtt.2KpP3KYKjxF9Rew2c-oAq0YdFawg9Lhc6yzMrSWfZcAzN8O2MrVQEHCAKfOVdCyDAvIEI-gcswjOvDCsZcTPiFITitJt1SGrYsjF4pc_7cua3CNgZ5qUBrZEKRGvcQkdpYswh2ozDxApJParJXa8s-h9YeEWRKG8aGhwQhBq5RVIepsFaAa2SDQA7YUn2rBWKFmJc9gngJQfDftticxhWPC0h9BMgBxx5tiU46tNu1ifyjaWOcVoIwtxfFCSv-p2btNHJJeBOAdQ61dC46qdO2CzujO4clRz0TrB2tliQBi0BKVG8mgYtxZFOGoDtre3sTYO6CS5xExmcOp9zUrHBeoFo5quBZFr5nZ84pQ0NrYBigwemDFE0htQM1YHCFESm1eY_sWSfRGkCLC2KqVXh0cClKjIF2Fazgaoy6qACttDccd0YVtVzFgyNAi1tKXKjNMhgZIyx5e_QmhjJcdDCOS0tzE-ecJRggZ31XzLlPVCeeiuliwJ_UzOWXHOJ0wYiwwtiZhQYIwF7GqHBmF6hrqbSLm0Pau5wLKSUdc3OgjGxWMs34okmnoIvTWoA1Am-IKxCISsCdy-iqFghasCdruLb7luKgMT7soJ95NY0LQOn4FSonEZPKIP_rBvmKJJWyOtl6qThFNzfYBQD2pTM4aXZKrOrYB7kbI_CPqM9dE740IM-suSyoEBCSi8NCB6feoMw5PNdTRDhnyuFPjKL3o_61gMjJwsW8Vq3CKMVByMJXq8QqCmQlyRXxhFVTcNdAYOeePA_JczfWIOGzCIc5wuuAHFxzfAfpWMtlEe3BMxYySXEBTG8meB7nYULth9XorFvYyM7giO4_h7YGqZEfe5hDxnAUpN00nLEwaWNfhaq9x4p7KkCEG6xIFzBhN__7OJUTgARjCagHAxBgSWDCY8qqHI4ZYpzxTI8qkPvTRZBylJZkOhGKdI_XCb9ulTy0cpeeAIF2Fw_UF7RKQ7IrnF1Ycza7MFQzd1i6wPE8fDgBFE1Jgfi_Fg8UsZtSS_q_xnV-pqOPAkDcK9MDt7obIejfHPaKTBZfa-_kp-67l_TRaudHCWoDQ4mtaZcTRo8kNX4BZ1ibUqytYU-IucCfnG32iOlVxCSzA_2CiQqvgiApu3KfiqekBM2YoaIoDEFzmwJVlsSvMDufCf3mo43YhkQFdEHxFLkpgS4WcGPCK59PuM8lNzlDXCvkeNY2lwN8yv7sI06YCz31Q38gqNjsmrBPRYTOQ550Ag8UoTE5dZUOUfhMMaomIYOnA2zUpU_tWy-Vq-F8AL8vVyjEtJRunGY-Q1D9qIaCI1YHmiKQLACiOwR6RDu-Ok0SmtCKeI9iNfqYgbnYyXP2VVIGcpw7uIwVeW_bVMnYqZIgzL4_kMQqGwmGImusoHKvNhRVc6wrkzCdhbXpmAK0nIhtSde4Q9JYqrTVmQBGRLLEc9tAK8-4ydcvJJ3PWCablnEASktKvInUh3g0xQ2teRoqC_fXCi--E0VySRQ7CGWmA8RxNJmvA2WakGplG5QhoK8hSNiIgXmXph_MQO6M34HQtfqyHVqeItfyOmgns747xGrPs"
VLESS_ENC_SERVER="mlkem768x25519plus.native.600.7SIPAtLwXE0BAcgnUkP8ERcxxHc0NMa-7GE0fcqjc4b8ckDaZ2WEGg7FvAbJs_0ovWXWLWz4CYwjGoqT9TaiMw"

# A base port whose `$1` successors are all free at once, for a lane that opens one
# inbound per shard on consecutive ports. The plain allocator returns a single port and
# its neighbours may be taken, so a sharded lane asks for the whole run in one bind.
matrix_srvport_range() {
  python3 -c 'import random, socket, sys
n = int(sys.argv[1])
kind = socket.SOCK_DGRAM if len(sys.argv) > 2 and sys.argv[2] == "udp" else socket.SOCK_STREAM
for _ in range(200):
    base = random.randint(20000, 45000 - n)
    held = []
    try:
        for i in range(n):
            held.append(socket.socket(socket.AF_INET, kind))
            held[-1].bind(("127.0.0.1", base + i))
    except OSError:
        for sock in held:
            sock.close()
        continue
    for sock in held:
        sock.close()
    print(base)
    break
else:
    sys.exit(1)' "$1" "${2:-tcp}"
}

matrix_srvport() {
  matrix_srvport_range 1 tcp
}

# The windows UDP socket keeps a closed allocator bind reserved, so the server gets
# the first UDP bind: pick the port in the non-ephemeral band without binding it.
matrix_udp_srvport() {
  python3 -c 'import random; print(random.randint(20000, 45000))'
}

matrix_udp_srvport_range() {
  python3 -c 'import random, sys; n = int(sys.argv[1]); print(random.randint(20000, 45000 - n))' "$1"
}

# Shadowsocks listens on TCP and UDP under one port; the server binds both, so pick a
# single non-ephemeral port without binding it here.
matrix_tcp_udp_srvport() {
  python3 -c 'import random; print(random.randint(20000, 45000))'
}

# IKEv2 always binds a main UDP port and a separate NAT-T UDP port; a TCP cell also
# binds the main port as its TCP listener.
matrix_ikev2_ports() {
  python3 - "$1" <<'PY'
import random, socket, sys
mode = sys.argv[1]
for _ in range(200):
    base = random.randint(20000, 45000 - 2)
    held = []
    try:
        for port in (base, base + 1):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("127.0.0.1", port))
            held.append(udp)
        if mode == "tcp":
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.bind(("127.0.0.1", base))
            held.append(tcp)
    except OSError:
        for sock in held:
            sock.close()
        continue
    for sock in held:
        sock.close()
    print(base, base + 1)
    break
else:
    sys.exit(1)
PY
}

matrix_udp_carrier() {
  case "$1" in
    connect-udp-h1-*|connect-udp-h2-*) return 1 ;;
    connect-udp-h3-*) return 0 ;;
    masque-h1-*|masque-h2-*|masque-h2c-*) return 1 ;;
    ikev2-udp-*) return 0 ;;
    *-http-h3-*|*-kcp-*|*-hysteria-*|*-quic-*|hysteria-*|tuic-*|juicity-*|masque-*|warp-*|wireguard-*|slipstream-*) return 0 ;;
    *) return 1 ;;
  esac
}

matrix_nested_carrier() {
  case "$1" in
    warp-gool-*|warp-mim-*) return 0 ;;
    *) return 1 ;;
  esac
}

# A WARP cell needs an external engine that speaks WARP. At this pin only Aether
# qualifies: Zray-Core and xray-core are skipped for WARP cells.
matrix_warp_needs_external_reference() {
  [[ "$1" == warp-* ]]
}

# The v2ray HTTP transport cells spell the carrier `http`, `tls-http` or `tls-http-h3`;
# `snell-obfs-http-raw` carries the word in its protocol name but is not this carrier.
matrix_http_carrier() {
  case "$1" in
    snell-obfs-http-raw-*) return 1 ;;
    *-http-*) return 0 ;;
    *) return 1 ;;
  esac
}

matrix_http_h3_carrier() {
  case "$1" in
    *-http-h3-*) return 0 ;;
    *) return 1 ;;
  esac
}

# The external engine a cell's ratio is read against; xray-core is the default reference, while the
# standalone protocols and v2ray HTTP name the engine that carries them at this pin.
matrix_reference_engine() {
  case "$1" in
    connect-udp-*) printf '%s\n' ferrox; return ;;
  esac
  if matrix_http_carrier "$1"; then
    printf '%s\n' sing-box
    return
  fi
  case "$1" in
    ikev2-* | sstp-* | hysteria-v1-* | anytls-* | tuic-* | shadowtls-* | snell-* | ssh-*) printf '%s\n' sing-box ;;
    slipstream-*) printf '%s\n' ferrox ;;
    juicity-*) printf '%s\n' juicity ;;
    openvpn-*) printf '%s\n' openvpn3 ;;
    warp-*) printf '%s\n' aether ;;
    *) printf '%s\n' xray-core ;;
  esac
}

# The harness reads the first external engine as its reference; keep the selected one first.
matrix_reference_first() {
  local reference="$1" have
  shift
  for have in "$@"; do
    [[ "${have%%=*}" == "$reference" ]] && printf '%s\n' "$have"
  done
  for have in "$@"; do
    [[ "${have%%=*}" == "$reference" ]] || printf '%s\n' "$have"
  done
}

matrix_slipstream_cell_engines() {
  local have
  for have in "$@"; do
    case "${have%%=*}" in
      ferrox | slipstream-rust | slipstream-anonvector) printf '%s\n' "$have" ;;
    esac
  done
}

matrix_cell_measures_alone() {
  local id="$1" have
  shift
  [[ "$id" == slipstream-* ]] || return 0
  for have in "$@"; do
    case "${have%%=*}" in
      slipstream-rust | slipstream-anonvector) return 1 ;;
    esac
  done
  return 0
}

# A filter names a whole rung: the id itself or a `-`-separated child of it, so
# `vless-raw-down-1` never selects `vless-raw-down-16`.
scenario_matches() {
  local id="$1" pattern="${2%%--srv-*}"
  [[ "$id" == "$pattern" || "$id" == "$pattern"-* ]]
}

# A sharded row carries its shard count in the id, so the baseline and the
# sharded variant can be selected, measured and charted independently.
matrix_scenario_shards() {
  local id="$1"
  if [[ "$id" =~ -shard([1-9][0-9]*)$ ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf '1\n'
  fi
}

# With a matrix shard count, every WARP gool row gets a second, explicitly
# sharded row beside the unsharded baseline. The baseline keeps the plain id, so
# older result files and filed gaps still name a row that exists.
matrix_scenario_variants() {
  local line id fields shards="${MATRIX_GOOL_SHARDS:-1}"
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    id="${line%% *}"
    fields="${line#"$id"}"
    printf '%s%s\n' "$id" "$fields"
    if [[ "$id" == warp-gool-* ]] && [[ "$shards" =~ ^[1-9][0-9]*$ ]] && (( shards > 1 )); then
      printf '%s-shard%s%s\n' "$id" "$shards" "$fields"
    fi
  done
}

# The scenario bases scripts/leg-gaps.txt files: the cells a bug-fix slice re-measures.
filed_gap_bases() {
  python3 "$(dirname "${BASH_SOURCE[0]}")/check-matrix-legs.py" --bases
}

matrix_server_serves() {
  case "$1:$2" in
    ferrox:connect-udp-*) return 0 ;;
    *:connect-udp-*) return 1 ;;
    sshd:ssh-*) return 0 ;;
    sshd:*) return 1 ;;
    ferrox:juicity-*) return 0 ;;
    juicity:juicity-*) return 0 ;;
    juicity:*) return 1 ;;
    ferrox:ssh-*) return 1 ;;
    ferrox:ikev2-*) return 0 ;;
    ferrox:slipstream-*) return 0 ;;
    ferrox:*-http-h3-*) return 0 ;;
    xray-core:ikev2-*) return 1 ;;
    sing-box:ikev2-*) return 0 ;;
    sshd:ikev2-*) return 1 ;;
    xray-core:ssh-*) return 1 ;;
    xray-core:slipstream-*) return 1 ;;
    slipstream-rust:slipstream-*) return 1 ;;
    slipstream-anonvector:slipstream-*) return 1 ;;
    xray-core:*-http-h3-*) return 1 ;;
    xray-core:juicity-*) return 1 ;;
    sing-box:*-http-h3-*) return 1 ;;
    xray-core:sstp-*) return 1 ;;
    xray-core:hysteria-v1-*) return 1 ;;
    sing-box:sstp-*) return 0 ;;
    sing-box:hysteria-v1-*) return 0 ;;
    sing-box:wireguard-*) return 0 ;;
    sing-box:anytls-*) return 0 ;;
    sing-box:tuic-*) return 0 ;;
    sing-box:shadowtls-*) return 0 ;;
    sing-box:snell-*) return 0 ;;
    sing-box:vless-http-*) return 0 ;;
    sing-box:vless-tls-http-*) return 0 ;;
    sing-box:vless-reality-http-*) return 0 ;;
    sing-box:vmess-http-*) return 0 ;;
    sing-box:vmess-tls-http-*) return 0 ;;
    sing-box:trojan-http-*) return 0 ;;
    sing-box:trojan-tls-http-*) return 0 ;;
    openvpn:openvpn-*) return 0 ;;
    openvpn:*) return 1 ;;
    sing-box:juicity-*) return 1 ;;
    ferrox:openvpn-*) return 1 ;;
    xray-core:openvpn-*) return 1 ;;
    sing-box:openvpn-*) return 1 ;;
    xray-core:*-quic-*) return 1 ;;
    sing-box:vless-quic-*) return 0 ;;
    sing-box:*) return 1 ;;
  esac
  return 0
}

# A pair can carry a scenario's transport and still not interoperate at its pins. Name that
# here rather than letting the cell fail as a workload fault: the reason reaches the bundle's
# skipped list, so a reader sees which side is behind instead of a zero.
matrix_engine_skip_reason() {
  local engine="$1" id="$2" role="${3:-client}" server="${4:-}"
  if [[ "$id" == connect-udp-* ]]; then
    if [[ "$engine" == ferrox ]]; then
      return 1
    fi
    if [[ "$role" == server ]]; then
      printf '%s\n' "$engine cannot serve CONNECT-UDP; ferrox is the only CONNECT-UDP server in this matrix"
    else
      printf '%s\n' "$engine has no CONNECT-UDP client; Foxy in ferrox is the only CONNECT-UDP client in this matrix"
    fi
    return 0
  fi
  if [[ "$id" == juicity-* ]]; then
    if [[ "$role" == server ]]; then
      if [[ "$engine" != ferrox && "$engine" != juicity ]]; then
        printf '%s\n' "$engine cannot serve Juicity at this pin"
        return 0
      fi
    elif [[ "$engine" != ferrox && "$engine" != juicity && "$engine" != zray-core && "$engine" != v2raya ]]; then
      printf '%s\n' "$engine has no Juicity client at this pin"
      return 0
    elif [[ "$engine" == v2raya ]]; then
      case "$id" in
        juicity-*-udp-*|juicity-*-mixed-*)
          printf '%s\n' "v2rayA at this pin dials every Juicity destination as TCP, so its client has no UDP lane"
          return 0 ;;
      esac
    fi
  fi
  if [[ "$id" == openvpn-* ]]; then
    if [[ "$role" == server ]]; then
      if [[ "$engine" != openvpn ]]; then
        printf '%s\n' "official OpenVPN is the only OpenVPN server in this matrix"
        return 0
      fi
    elif [[ "$engine" != openvpn && "$engine" != openvpn3 && "$engine" != ferrox ]]; then
      printf '%s\n' "official OpenVPN, official OpenVPN 3 and ferrox are the OpenVPN clients in this cell"
      return 0
    fi
    return 1
  fi
  if [[ "$id" == sstp-* ]]; then
    if [[ "$role" == server && "$engine" != ferrox && "$engine" != sing-box ]]; then
      printf '%s\n' "ferrox and sing-box are the SSTP server comparators in this cell"
      return 0
    fi
    if [[ "$role" == client ]]; then
      case "$engine" in
        ferrox | sing-box) ;;
        *)
          printf '%s\n' "$engine at this pin has no SSTP client"
          return 0
          ;;
      esac
    fi
    return 1
  fi
  if [[ "$engine" == openvpn || "$engine" == openvpn3 ]]; then
    printf '%s\n' "official OpenVPN carries only the OpenVPN cells"
    return 0
  fi
  if [[ "$engine" == slipstream-rust || "$engine" == slipstream-anonvector ]]; then
    case "$id" in
      slipstream-*) ;;
      *)
        printf '%s\n' "$engine carries only the SlipStream cells"
        return 0
        ;;
    esac
  fi
  if [[ "$id" == ikev2-* ]]; then
    if [[ "$engine" != ferrox && "$engine" != sing-box ]]; then
      if [[ "$role" == server ]]; then
        printf '%s\n' "$engine has no IKEv2 server at this pin"
      else
        printf '%s\n' "$engine has no IKEv2 client at this pin"
      fi
      return 0
    fi
    return 1
  fi
  if [[ "$engine" == ferrox-splice ]]; then
    if [[ "$role" == server ]]; then
      printf '%s\n' "ferrox-splice is a client relay variant, not a server"
      return 0
    fi
    if matrix_http_h3_carrier "$id"; then
      printf '%s\n' "native HTTP/3 cells measure the default ferrox client only"
      return 0
    fi
    case "$id" in
      vless-*) return 1 ;;
      *)
        printf '%s\n' "ferrox-splice names the VLESS relay handoff; this scenario has no VLESS outbound"
        return 0
        ;;
    esac
  fi
  if [[ "$id" == slipstream-* ]]; then
    case "$engine" in
      ferrox) return 1 ;;
      slipstream-rust | slipstream-anonvector)
        if [[ "$role" == server ]]; then
          printf '%s\n' "$engine cannot serve SlipStream in this matrix; raw upstream servers only dial a fixed target"
          return 0
        fi
        if [[ -n "$server" && "$server" != ferrox ]]; then
          printf '%s\n' "$engine runs SlipStream through the ferrox reference server only"
          return 0
        fi
        return 1
        ;;
      *)
        if [[ "$role" == server ]]; then
          printf '%s\n' "$engine cannot serve SlipStream; the pinned comparators take a fixed target"
        else
          printf '%s\n' "$engine has no SlipStream client at this pin"
        fi
        return 0
        ;;
    esac
  fi
  if [[ "$engine" == juicity && "$id" != juicity-* ]]; then
    printf '%s\n' "the Juicity reference carries only the Juicity cells"
    return 0
  fi
  if [[ "$engine" == v2raya && "$id" != juicity-* ]]; then
    printf '%s\n' "v2rayA carries only the Juicity cells"
    return 0
  fi
  if [[ "$id" == shadowtls-* ]]; then
    if [[ "$engine" != ferrox && "$engine" != sing-box && "$engine" != mihomo ]]; then
      if [[ "$role" == server ]]; then
        printf '%s\n' "$engine cannot serve ShadowTLS at this pin"
      else
        printf '%s\n' "$engine has no ShadowTLS client at this pin"
      fi
      return 0
    fi
  fi
  if matrix_http_carrier "$id"; then
    if matrix_http_h3_carrier "$id"; then
      if [[ "$engine" != ferrox ]]; then
        if [[ "$role" == server ]]; then
          printf '%s\n' "$engine has no native HTTP/3 server at this pin"
        else
          printf '%s\n' "$engine has no native HTTP/3 client at this pin"
        fi
        return 0
      fi
    else
      case "$engine" in
        ferrox | sing-box) ;;
        *)
          if [[ "$role" == server ]]; then
            printf '%s\n' "$engine has no v2ray HTTP server at this pin"
          else
            printf '%s\n' "$engine has no v2ray HTTP client at this pin"
          fi
          return 0
          ;;
      esac
    fi
  fi
  if [[ "$engine" == xray-core-rust ]]; then
    case "$id" in
      vless-*-udp-*|vless-*-mixed-*)
        printf '%s\n' "xray-core-rust at this pin delivers duplicate bytes on a VLESS UDP relay"
        return 0 ;;
    esac
    if [[ "$role" == client && "$server" == ferrox && "$id" == vmess-raw-mux-down-* ]]; then
      printf '%s\n' "xray-core-rust's VMess Mux.Cool download fails against ferrox's server"
      return 0
    fi
  fi
  if [[ "$engine" == xray-rs ]]; then
    case "$id" in
      vless-*-udp-*|vless-*-mixed-*)
        printf '%s\n' "xray-rs at this pin refuses VLESS UDP ASSOCIATE targets"
        return 0 ;;
    esac
  fi
  if [[ "$engine" == shar-core ]]; then
    case "$id" in
      vless-*-udp-*|vless-*-mixed-*)
        printf '%s\n' "shar-core at this pin stalls or drops VLESS UDP datagrams in this matrix"
        return 0 ;;
      vless-raw-idle-100)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "shar-core at this pin fails SOCKS greetings under the idle fan-in"
          return 0
        fi ;;
      vless-raw-idle-1000)
        printf '%s\n' "shar-core at this pin fails SOCKS greetings under the idle fan-in"
        return 0 ;;
    esac
    if [[ "$role" == client && "$server" == xray-core && "$id" == vless-*-xhttp-h1-* ]]; then
      printf '%s\n' "shar-core's XHTTP HTTP/1.1 dial does not complete against xray-core's server"
      return 0
    fi
  fi
  if [[ "$engine" == clash-rs || "$engine" == corduit || "$engine" == mihomo || "$engine" == concord ]]; then
    if [[ "$role" == server ]]; then
      printf '%s\n' "$engine is a client-only comparator"
      return 0
    fi
  fi
  if [[ "$engine" == clash-rs ]]; then
    case "$id" in
      *-mux-*)
        printf '%s\n' "clash-rs expresses no Mux.Cool"; return 0 ;;
      *-quic-*)
        printf '%s\n' "clash-rs has no QUIC transport for this protocol"; return 0 ;;
      hysteria-*|*-hysteria-*)
        printf '%s\n' "clash-rs at this pin has no VLESS-over-Hysteria or Hysteria v1"; return 0 ;;
      *-kcp-*)
        printf '%s\n' "clash-rs at this pin has no KCP transport"; return 0 ;;
      *-httpupgrade-*)
        printf '%s\n' "clash-rs at this pin has no HTTPUpgrade transport"; return 0 ;;
      snell-*|ssh-*)
        printf '%s\n' "clash-rs at this pin has no Snell or SSH client"; return 0 ;;
      *-encryption-*)
        printf '%s\n' "clash-rs at this pin has no VLESS encryption field"; return 0 ;;
      masque-*|warp-*)
        printf '%s\n' "clash-rs at this pin has no MASQUE or WARP carrier"; return 0 ;;
      wireguard-*)
        printf '%s\n' "clash-rs's WireGuard needs the per-engine identity the matrix does not mint for it yet"; return 0 ;;
      tuic-*)
        printf '%s\n' "clash-rs's TUIC client is not wired in this matrix yet"; return 0 ;;
      trojan-raw-*|trojan-grpc-*|trojan-reality-*|trojan-tls-xhttp-*|trojan-tls-httpupgrade-*)
        printf '%s\n' "clash-rs's Trojan carries only TLS raw, ws and grpc"; return 0 ;;
      vmess-reality-*)
        printf '%s\n' "clash-rs's VMess has no REALITY"; return 0 ;;
      vless-xhttp-*|vless-tls-xhttp-*|vmess-xhttp-*|vmess-tls-xhttp-*)
        printf '%s\n' "clash-rs's xhttp dial is not wired against these stream modes"; return 0 ;;
      vless-grpc-*|vmess-grpc-*)
        printf '%s\n' "clash-rs's cleartext gRPC needs TLS"; return 0 ;;
      *-grpc-multi-*)
        printf '%s\n' "clash-rs has no gRPC multi-mode"; return 0 ;;
      vless-reality-grpc-*)
        printf '%s\n' "clash-rs's REALITY dial is TCP-only in this matrix"; return 0 ;;
      http-raw-*)
        printf '%s\n' "clash-rs at this pin has no HTTP proxy outbound"; return 0 ;;
      socks-raw-*)
        printf '%s\n' "clash-rs's SOCKS outbound is not wired in this matrix yet"; return 0 ;;
      trojan-ws-*|trojan-tls-ws-*|trojan-xhttp-*)
        printf '%s\n' "clash-rs's Trojan carries only TLS raw and TLS gRPC"; return 0 ;;
      vless-reality-xhttp-*)
        printf '%s\n' "clash-rs's xhttp dial is not wired against these stream modes"; return 0 ;;
      *-ws-ed-*)
        printf '%s\n' "clash-rs's WebSocket early data is not wired in this matrix"; return 0 ;;
      *reality-edge-*|*reality-ios-*|*reality-android-*|*reality-random-*|*reality-randomized-*|*reality-firefox-*|*reality-safari-*)
        printf '%s\n' "clash-rs ignores client-fingerprint, so it cannot dial this uTLS REALITY preset"; return 0 ;;
      vless-vision-reality-udp-*)
        if [[ "$role" == client && "$server" == xray-core ]]; then
          printf '%s\n' "clash-rs's Vision REALITY UDP relay does not complete against xray-core's server"
          return 0
        fi ;;
      vless-*-mixed-*)
        printf '%s\n' "clash-rs's VLESS mixed TCP and UDP flows do not complete together"; return 0 ;;
      vless-*-down-*|vless-*-idle-*|vless-*-setup-*)
        printf '%s\n' "clash-rs's VLESS writes its request header on the first client write, and a download, held-open or setup row never writes"; return 0 ;;
      shadowsocks-*-down-*|shadowsocks-*-idle-*|shadowsocks2022-*-down-*|shadowsocks2022-*-idle-*)
        printf '%s\n' "clash-rs's Shadowsocks writes its target address on the first client write, and a download or held-open row never writes"; return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*) ;;
          *) printf '%s\n' "clash-rs's Shadowsocks has no stream layer"; return 0 ;;
        esac ;;
    esac
    return 1
  fi
  if [[ "$engine" == corduit ]]; then
    case "$id" in
      *reality-*)
        printf '%s\n' "corduit's REALITY handshake fails against both matrix servers"; return 0 ;;
      *-mux-*)
        printf '%s\n' "corduit expresses no Mux.Cool"; return 0 ;;
      *-quic-*)
        printf '%s\n' "corduit has no QUIC transport for this protocol"; return 0 ;;
      anytls-*)
        printf '%s\n' "corduit at this pin has no AnyTLS"; return 0 ;;
      hysteria-*|*-hysteria-*)
        printf '%s\n' "corduit at this pin has no VLESS-over-Hysteria or Hysteria v1"; return 0 ;;
      *-kcp-*)
        printf '%s\n' "corduit at this pin has no KCP transport"; return 0 ;;
      *-httpupgrade-*)
        printf '%s\n' "corduit at this pin has no HTTPUpgrade transport"; return 0 ;;
      *-xhttp-*)
        printf '%s\n' "corduit at this pin has no xhttp transport"; return 0 ;;
      *-grpc-*)
        printf '%s\n' "corduit at this pin has no gRPC transport"; return 0 ;;
      *-encryption-*)
        printf '%s\n' "corduit at this pin has no VLESS encryption field"; return 0 ;;
      masque-*|warp-*)
        printf '%s\n' "corduit at this pin has no MASQUE or WARP carrier"; return 0 ;;
      wireguard-*)
        printf '%s\n' "corduit's WireGuard needs the per-engine identity the matrix does not mint for it yet"; return 0 ;;
      tuic-*|hysteria2-*)
        printf '%s\n' "corduit's TUIC and Hysteria2 clients are built only under optional features this matrix does not enable"; return 0 ;;
      shadowsocks2022-*)
        printf '%s\n' "corduit's Shadowsocks is 2017 AEAD, not 2022"; return 0 ;;
      trojan-raw-*|trojan-tls-ws-*|trojan-ws-*)
        printf '%s\n' "corduit's Trojan carries only TLS raw"; return 0 ;;
      http-raw-*|socks-raw-*)
        printf '%s\n' "corduit's HTTP and SOCKS outbounds are not wired in this matrix yet"; return 0 ;;
      ssh-*)
        printf '%s\n' "corduit has no SSH outbound"; return 0 ;;
      *-ws-ed-*)
        printf '%s\n' "corduit's WebSocket early data is not wired in this matrix"; return 0 ;;
      vless-vision-*)
        printf '%s\n' "corduit declares the Vision flow but sends no Vision framing"; return 0 ;;
      shadowsocks-*)
        case "$id" in
          shadowsocks-raw-*) ;;
          *) printf '%s\n' "corduit's Shadowsocks has no stream layer"; return 0 ;;
        esac ;;
      snell-*)
        printf '%s\n' "corduit's FFI config parser rejects Snell"; return 0 ;;
      vless-*-up-*)
        printf '%s\n' "corduit's VLESS waits for the server response header before writing, so an upload-only row deadlocks"; return 0 ;;
    esac
    case "$id" in
      vless-raw-*|vless-ws-*|vless-tls-ws-*|vless-quic-*|vless-httpupgrade-*)
        printf '%s\n' "corduit's VLESS carries only raw TCP with TLS"; return 0 ;;
    esac
    return 1
  fi
  if [[ "$engine" == mihomo || "$engine" == concord ]]; then
    case "$id" in
      *-mux-*)
        printf '%s\n' "$engine expresses no Mux.Cool"; return 0 ;;
      *-quic-*)
        printf '%s\n' "$engine has no QUIC transport for this protocol"; return 0 ;;
      hysteria-*|hysteria2-*|*-hysteria-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's Hysteria outbound yet"; return 0 ;;
      *-kcp-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's KCP transport yet"; return 0 ;;
      *-httpupgrade-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's HTTPUpgrade transport yet"; return 0 ;;
      *-xhttp-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's xhttp transport yet"; return 0 ;;
      *-grpc-multi-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's gRPC multi-mode yet"; return 0 ;;
      *-encryption-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's VLESS encryption field yet"; return 0 ;;
      masque-*|warp-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's MASQUE or WARP carrier yet"; return 0 ;;
      snell-*|tuic-*|ssh-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's Snell, TUIC or SSH outbound yet"; return 0 ;;
      wireguard-*)
        printf '%s\n' "$engine's WireGuard needs the per-engine identity the matrix does not mint for it yet"; return 0 ;;
      http-raw-*|socks-raw-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's HTTP or SOCKS outbound yet"; return 0 ;;
      trojan-raw-*|trojan-grpc-*|trojan-ws-*|trojan-xhttp-*|trojan-tls-xhttp-*|trojan-tls-httpupgrade-*)
        printf '%s\n' "$engine's Trojan is TLS-only and the shared Clash adapter does not wire its xhttp or HTTPUpgrade variants"; return 0 ;;
      vless-reality-grpc-*)
        printf '%s\n' "$engine's REALITY-gRPC combination is not exercised by this matrix yet"; return 0 ;;
      vless-grpc-*|vmess-grpc-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's cleartext gRPC yet"; return 0 ;;
      *-ws-ed-*)
        printf '%s\n' "the shared Clash adapter does not wire $engine's WebSocket early data yet"; return 0 ;;
      vless-*-down-*|vless-*-idle-*|vless-*-setup-*)
        printf '%s\n' "$engine's VLESS writes its request header on the first client write, and a download, held-open or setup row never writes"; return 0 ;;
      shadowsocks-*-down-*|shadowsocks-*-idle-*|shadowsocks2022-*-down-*|shadowsocks2022-*-idle-*)
        printf '%s\n' "$engine's Shadowsocks writes its target address on the first client write, and a download or held-open row never writes"; return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*) ;;
          *) printf '%s\n' "$engine's Shadowsocks has no stream layer"; return 0 ;;
        esac ;;
      *reality-*)
        if [[ "$role" == client && "$server" == xray-core ]]; then
          printf '%s\n' "$engine's REALITY client lacks the X25519MLKEM768 key share xray-core's server requires"
          return 0
        fi ;;
    esac
    return 1
  fi
  if [[ "$id" == snell-* ]]; then
    if [[ "$role" == server && "$engine" != ferrox && "$engine" != sing-box ]]; then
      printf '%s\n' "ferrox and sing-box are the Snell server comparators in this cell"
      return 0
    fi
    if [[ "$role" == client ]]; then
      case "$engine" in
        ferrox | sing-box) ;;
        *)
          printf '%s\n' "$engine at this pin has no Snell client"
          return 0
          ;;
      esac
    fi
  fi
  if [[ "$id" == ssh-* ]]; then
    if [[ "$role" == server ]]; then
      if [[ "$engine" != sshd ]]; then
        printf '%s\n' "the matrix serves SSH with a loopback sshd, not $engine"
        return 0
      fi
    else
      case "$engine" in
        ferrox | sing-box) ;;
        *)
          printf '%s\n' "$engine at this pin has no SSH client"
          return 0
          ;;
      esac
    fi
  fi
  if [[ "$id" == anytls-* ]]; then
    if [[ "$role" == server && "$engine" != ferrox && "$engine" != sing-box ]]; then
      printf '%s\n' "ferrox and sing-box are the AnyTLS server comparators in this cell"
      return 0
    fi
    if [[ "$role" == client ]]; then
      case "$engine" in
        zray-core)
          printf '%s\n' "zray-core at this pin implements its own AnyTLS v2 framing, not the standard AnyTLS dialect this matrix pairs"
          return 0 ;;
        ferrox | sing-box | xray-core-rust | ours | aerion | clash-rs | mihomo | concord) ;;
        *)
          printf '%s\n' "$engine at this pin has no AnyTLS client"
          return 0
          ;;
      esac
      case "$id" in
        anytls-*-udp-*|anytls-*-mixed-*)
          case "$engine" in
            ferrox | sing-box) ;;
            *)
              printf '%s\n' "$engine at this pin has no AnyTLS UoT lane"
              return 0
              ;;
          esac
          ;;
      esac
    fi
  fi
  if [[ "$id" == tuic-* ]]; then
    if [[ "$role" == server && "$engine" != ferrox && "$engine" != sing-box ]]; then
      printf '%s\n' "ferrox and sing-box are the TUIC server comparators in this cell"
      return 0
    fi
    if [[ "$role" == client ]]; then
      case "$engine" in
        ferrox | sing-box | xray-core-rust | zray-core | ours) ;;
        *)
          printf '%s\n' "$engine at this pin has no TUIC client"
          return 0
          ;;
      esac
    fi
  fi
  if [[ "$id" == wireguard-kernel-* ]]; then
    if [[ "$(uname -s)" != Linux ]]; then
      printf '%s\n' "the kernel WireGuard device is Linux-only"
      return 0
    fi
    if [[ "$role" == client && "$engine" != ferrox ]]; then
      printf '%s\n' "only ferrox opens the kernel WireGuard device in this matrix"
      return 0
    fi
    if [[ "$role" == client && ! -d /sys/module/wireguard ]]; then
      printf '%s\n' "this runner has no wireguard module"
      return 0
    fi
  fi
  if [[ "$engine" == "aether" ]]; then
    case "$id" in
      masque-* | wireguard-raw-* | warp-*) ;;
      *)
        printf '%s\n' "Aether at this pin only speaks MASQUE, WireGuard and WARP"
        return 0
        ;;
    esac
    if [[ "$role" == server ]]; then
      printf '%s\n' "Aether is a client-only reference"
      return 0
    fi
    if [[ "$role" == client && "$id" == warp-* ]] \
      && (( $(matrix_scenario_shards "$id") > 1 )); then
      printf '%s\n' "Aether's adapter opens one WARP session, so a sharded row has no shard-for-shard reference"
      return 0
    fi
  fi
  if [[ "$engine" == zray-core && "$role" == server && "$id" == warp-* ]]; then
    printf '%s\n' "Zray-Core at this pin has a WARP client, not a WARP server"
    return 0
  fi
  if [[ "$engine" == zray-core && "$id" == warp-* ]]; then
    printf '%s\n' "Zray-Core at this pin drops ADDRESS_ASSIGN and dials from its configured address, which a shared WARP server has already assigned to another tunnel"
    return 0
  fi
  if [[ "$engine" == sing-box && "$id" == shadowsocks* && "$id" != shadowsocks-raw-* && "$id" != shadowsocks2022-raw-* ]]; then
    printf '%s\n' "sing-box at this pin has no stream layer on a Shadowsocks outbound"
    return 0
  fi
  if [[ "$engine" == ferrox && "$role" == server && "$id" == shadowsocks*reality* ]]; then
    printf '%s\n' "ferrox has no Shadowsocks REALITY server role; this lane dials it and xray-core serves it"
    return 0
  fi
  if [[ "$id" == vless-vision-reality-android-* && "$role" == client ]]; then
    case "$engine" in
      xray-core | xray-core-rust | sing-box | zray-core)
        printf '%s\n' "android's uTLS preset has no TLS 1.3 suites or key share, so REALITY cannot establish"
        return 0
        ;;
    esac
  fi
  if [[ "$role" == client && "$server" == xray-core && "$id" == *reality-* ]]; then
    case "$engine" in
      aerion)
        printf '%s\n' "aerion's REALITY ClientHello lacks the X25519MLKEM768 key share xray-core's server requires"
        return 0 ;;
      sing-box)
        case "$id" in
          *reality-firefox-*|*reality-safari-*)
            printf '%s\n' "sing-box's firefox and safari uTLS presets lack the X25519MLKEM768 key share xray-core's server requires"
            return 0 ;;
        esac ;;
      ours)
        case "$id" in
          *reality-safari-*)
            printf '%s\n' "ours's safari uTLS preset lacks the X25519MLKEM768 key share xray-core's server requires"
            return 0 ;;
        esac ;;
    esac
  fi
  if [[ "$role" == client && "$server" == ferrox && "$engine" == xray-rust && "$id" == *-grpc-* ]]; then
    printf '%s\n' "xray-rust's gRPC client does not complete a session against ferrox's gRPC server"
    return 0
  fi
  if [[ "$role" == server && "$engine" == xray-core ]]; then
    case "$id" in
      vless-vision-reality-edge-* | vless-vision-reality-ios-* | vless-vision-reality-random-* | vless-vision-reality-randomized-*)
        printf '%s\n' "xray-core at this pin refuses the edge, ios and random uTLS hellos, including randomized, so REALITY cannot establish"
        return 0
        ;;
    esac
  fi
  if [[ "$engine" == zray-core ]]; then
    case "$id" in
      *-xhttp-h3-*)
        printf '%s\n' "zray-core at this pin has no xhttp over HTTP/3 dial"
        return 0 ;;
      vless-raw-mux-udp-*) ;;
      vless-raw-mux-down-*|vless-raw-mux-mixed-*)
        printf '%s\n' "zray-core's VLESS Mux.Cool TCP sessions do not complete against these matrix servers"
        return 0 ;;
      vless-raw-mux-up-*|vless-raw-mux-duplex-*)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "zray-core's VLESS Mux.Cool upload closes early against ferrox's server"
          return 0
        fi ;;
      vless-vision-reality-udp-*)
        printf '%s\n' "zray-core's VLESS Vision REALITY UDP relay stalls against both matrix servers"
        return 0 ;;
      tuic-*-udp-*)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "zray-core's TUIC UDP datagram exchange stalls against ferrox's TUIC server"
          return 0
        fi ;;
      *reality-random-*|*reality-randomized-*)
        printf '%s\n' "zray-core's REALITY random and randomized uTLS presets do not establish a handshake"
        return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*) ;;
          *)
            printf '%s\n' "zray-core at this pin carries Shadowsocks only over the raw carrier"
            return 0
            ;;
        esac
        ;;
    esac
    if [[ "$role" == client && "$server" == ferrox && "$id" == vmess-grpc-* ]]; then
      printf '%s\n' "zray-core's cleartext VMess gRPC session does not complete against ferrox's gRPC server"
      return 0
    fi
  fi
  if [[ "$engine" == aerion ]]; then
    case "$id" in
      masque-*|warp-*)
        printf '%s\n' "aerion at this pin has no MASQUE or WARP outbound"; return 0 ;;
      wireguard-*)
        printf '%s\n' "aerion at this pin has no WireGuard outbound"; return 0 ;;
      hysteria-v1-*)
        printf '%s\n' "aerion at this pin implements Hysteria2, not Hysteria v1"; return 0 ;;
      trojan-raw-*|trojan-ws-*|trojan-grpc-*|trojan-httpupgrade-*|trojan-xhttp-*|trojan-reality-*)
        printf '%s\n' "aerion's Trojan client requires TLS without REALITY"; return 0 ;;
      vmess-*-mux-*|trojan-*-mux-*|shadowsocks-raw-mux-*|shadowsocks2022-raw-mux-*)
        printf '%s\n' "aerion expresses Mux.Cool on VLESS only"; return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*) ;;
          *)
            printf '%s\n' "aerion carries Shadowsocks only over raw TCP without TLS"
            return 0
            ;;
        esac
        ;;
      *-xhttp-*mux-*)
        printf '%s\n' "aerion does not wire XHTTP xmux pooling"; return 0 ;;
      *-xhttp-streamup-*|*-xhttp-packets-*) ;;
      *-xhttp-*)
        printf '%s\n' "aerion's XHTTP client implements only packet-up and stream-up"; return 0 ;;
    esac
    if [[ "$role" == client && "$server" == ferrox ]]; then
      case "$id" in
        vless-raw-mux-duplex-*)
          printf '%s\n' "aerion's VLESS Mux.Cool upload stream closes early against ferrox's server"
          return 0 ;;
        vmess-*grpc-*)
          printf '%s\n' "aerion's VMess gRPC client does not complete a session against ferrox's gRPC server"
          return 0 ;;
      esac
    fi
  fi
  if [[ "$engine" == ours ]]; then
    case "$id" in
      vmess-*)
        printf '%s\n' "ours at this pin has no VMess outbound"; return 0 ;;
      hysteria-*)
        printf '%s\n' "the ours adapter does not map the Xray Hysteria v1 outbound yet"; return 0 ;;
      *-hysteria-*)
        printf '%s\n' "ours at this pin has no VLESS-over-Hysteria transport"; return 0 ;;
      masque-*|warp-*)
        printf '%s\n' "ours at this pin has no MASQUE or WARP outbound"; return 0 ;;
      wireguard-*)
        printf '%s\n' "ours at this pin has no WireGuard outbound"; return 0 ;;
      http-raw-*|socks-raw-*)
        printf '%s\n' "ours at this pin has no HTTP or SOCKS outbound" ; return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*)
            case "$id" in
              *-mux-*)
                printf '%s\n' "ours wires Xray Mux.Cool on VLESS only"; return 0 ;;
            esac ;;
          *)
            printf '%s\n' "ours carries Shadowsocks only over raw TCP without TLS"
            return 0
            ;;
        esac
        ;;
      trojan-raw-*|trojan-ws-*|trojan-grpc-*|trojan-httpupgrade-*|trojan-xhttp-*)
        printf '%s\n' "ours's Trojan client requires TLS"; return 0 ;;
      trojan-tls-xhttp-h3-*)
        printf '%s\n' "ours's Trojan XHTTP dial speaks HTTP/1.1 or HTTP/2, not HTTP/3"; return 0 ;;
      *-httpupgrade-ed-*)
        printf '%s\n' "ours at this pin has no HTTPUpgrade early-data support"; return 0 ;;
    esac
  fi
  if [[ "$engine" == rxray ]]; then
    case "$id" in
      warp-*)
        printf '%s\n' "rxray at this pin dials MASQUE, not the WARP profile outbound"
        return 0 ;;
      masque-h2-down-*)
        printf '%s\n' "rxray's MASQUE HTTP/2 client fails every matrix session"
        return 0 ;;
      masque-down-*)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "rxray's MASQUE client does not complete a session against ferrox's server"
          return 0
        fi ;;
      vless-raw-mux-down-*|vless-raw-mux-mixed-*)
        printf '%s\n' "rxray's VLESS Mux.Cool TCP download fails against these matrix servers"
        return 0 ;;
      vmess-*-mux-down-*)
        printf '%s\n' "rxray's VMess Mux.Cool download fails against these matrix servers"
        return 0 ;;
      trojan-*-mux-*|shadowsocks*-mux-*)
        printf '%s\n' "rxray at this pin wires Mux.Cool on VLESS and VMess only"
        return 0 ;;
      shadowsocks-*|shadowsocks2022-*)
        case "$id" in
          shadowsocks-raw-*|shadowsocks2022-raw-*) ;;
          *)
            printf '%s\n' "rxray at this pin has no stream layer on a Shadowsocks outbound"
            return 0 ;;
        esac ;;
      *-kcp-*)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "rxray's KCP client does not interoperate with ferrox's KCP server"
          return 0
        fi ;;
      vless-vision-*)
        if [[ "$role" == client && "$server" == ferrox ]]; then
          printf '%s\n' "rxray's Vision flow corrupts the payload against ferrox's Vision server"
          return 0
        fi ;;
    esac
    if [[ "$role" == client && "$server" == xray-core && "$id" == vless-vision-reality-udp-* ]]; then
      printf '%s\n' "rxray's VLESS Vision REALITY UDP ASSOCIATE fails against xray-core's server"
      return 0
    fi
    if [[ "$role" == client && "$server" == ferrox && "$id" == vmess-*grpc-* ]]; then
      printf '%s\n' "rxray's VMess gRPC client does not complete a session against ferrox's gRPC server"
      return 0
    fi
  fi
  if [[ "$engine" == xray-rs ]]; then
    case "$id" in
      masque-*|warp-*)
        printf '%s\n' "xray-rs at this pin has no MASQUE or WARP carrier"; return 0 ;;
      hysteria-*|*-hysteria-*)
        printf '%s\n' "xray-rs at this pin has no Hysteria transport"; return 0 ;;
      wireguard-*)
        printf '%s\n' "xray-rs's WireGuard settings parser does not read the matrix's Xray dialect"; return 0 ;;
      *-mux-*)
        printf '%s\n' "xray-rs at this pin parses mux but never wires it"; return 0 ;;
      *-grpc-*)
        printf '%s\n' "xray-rs at this pin declares gRPC stream settings but does not wire them"; return 0 ;;
      *-kcp-*)
        printf '%s\n' "xray-rs at this pin has no KCP transport wiring"; return 0 ;;
      *-quic-*)
        printf '%s\n' "xray-rs at this pin has no QUIC transport"; return 0 ;;
      *-xhttp-*)
        printf '%s\n' "xray-rs's XHTTP dial does not complete a session against these matrix servers"; return 0 ;;
      *-encryption-*)
        printf '%s\n' "xray-rs at this pin does not read the VLESS encryption field"; return 0 ;;
      *-reality-*)
        printf '%s\n' "xray-rs at this pin never seals the REALITY ClientHello"; return 0 ;;
      *-tls-*)
        printf '%s\n' "xray-rs at this pin ignores caCertFile and pinnedPeerCertSha256, so the matrix's self-signed TLS peer cannot verify"; return 0 ;;
      vmess-*)
        printf '%s\n' "xray-rs's VMess client does not complete a session against these matrix servers"; return 0 ;;
      trojan-*)
        case "$id" in
          trojan-raw-*) ;;
          *)
            printf '%s\n' "xray-rs's Trojan outbound carries only raw TCP"; return 0 ;;
        esac ;;
      shadowsocks-*|shadowsocks2022-*)
        printf '%s\n' "xray-rs's Shadowsocks outbound does not encrypt the stream"; return 0 ;;
    esac
  fi
  case "$engine:$id" in
    sing-box:*-mux-*)
      printf '%s\n' "sing-box at this pin has no Mux.Cool carrier" ;;
    zray-core:vmess-*-mux-*|zray-core:trojan-*-mux-*|zray-core:shadowsocks*-mux-*)
      printf '%s\n' "zray-core at this pin supports Mux.Cool for VLESS only" ;;
    sing-box:*-quic-*)
      if [[ "$role" == client ]]; then
        printf '%s\n' "sing-box at this pin has no QUIC transport"
      else
        return 1
      fi ;;
    sing-box:*-xhttp-*|sing-box:*-kcp-*)
      printf '%s\n' "sing-box at this pin has no xhttp or KCP transport" ;;
    sing-box:*-hysteria-*)
      printf '%s\n' "sing-box at this pin has no VLESS over Hysteria transport" ;;
    sing-box:*-encryption-*)
      printf '%s\n' "sing-box at this pin has no VLESS encryption field" ;;
    sing-box:*-httpupgrade-ed-*)
      printf '%s\n' "sing-box at this pin has no HTTPUpgrade early-data support" ;;
    xray-core:*-quic-*)
      printf '%s\n' "xray-core has no QUIC transport at this pin; xhttp stream-one h3 replaces it" ;;
    xray-rust:*-quic-*)
      printf '%s\n' "xray-rust has no QUIC transport at this pin" ;;
    zray-core:*-quic-*)
      printf '%s\n' "zray-core at this pin has no VLESS over QUIC transport" ;;
    xray-core:*-xhttp-h2c-*)
      printf '%s\n' "xray-core at this pin speaks cleartext xhttp as HTTP/1.1, not h2c" ;;
    xray-core-rust:*-xhttp-h2c-*|xray-rust:*-xhttp-h2c-*|zray-core:*-xhttp-h2c-*)
      printf '%s\n' "$engine at this pin has no cleartext h2c xhttp dial" ;;
    xray-core:masque-h1-*|xray-core:masque-h2c-*)
      if [[ "$role" == server ]]; then
        printf '%s\n' "xray-core's MASQUE inbound speaks CONNECT-IP over h3/h2, not h1/h2c"
      else
        printf '%s\n' "xray-core at this pin has no h1/h2c MASQUE carrier"
      fi ;;
    aether:masque-h1-*|aether:masque-h2c-*)
      printf '%s\n' "Aether at this pin dials MASQUE over h3/h2, not h1/h2c" ;;
    xray-core-rust:wireguard-*|zray-core:wireguard-*|xray-rust:wireguard-*)
      printf '%s\n' "$engine at this pin has no WireGuard handler" ;;
    xray-rust:*-hysteria-*)
      printf '%s\n' "xray-rust at this pin has no VLESS over Hysteria; its Hysteria outbound is the native proxy protocol" ;;
    xray-core-rust:*-hysteria-*)
      printf '%s\n' "xray-core-rust's Hysteria dial reads the VLESS server as a domain and refuses it without DNS resolution" ;;
    xray-core-rust:*-xhttp-streamup-*)
      printf '%s\n' "xray-core-rust's XHTTP stream-up dial does not complete against these matrix servers" ;;
    xray-core-rust:*-xhttp-streamone-*)
      if [[ "$role" == client && "$server" == xray-core ]]; then
        printf '%s\n' "xray-core-rust's XHTTP stream-one dial does not complete against xray-core's server"
      else
        return 1
      fi ;;
    xray-core-rust:*-httpupgrade-ed-*)
      if [[ "$role" == client && "$server" == xray-core ]]; then
        printf '%s\n' "xray-core-rust's HTTPUpgrade early-data dial does not complete against xray-core's server"
      else
        return 1
      fi ;;
    xray-core-rust:*-reality-grpc-*)
      printf '%s\n' "xray-core-rust's REALITY-gRPC dial does not complete against these matrix servers" ;;
    xray-core-rust:tuic-*-udp-*)
      printf '%s\n' "xray-core-rust's TUIC UDP relay cannot complete against either matrix server" ;;
    xray-core-rust:masque-*|zray-core:masque-*|sing-box:masque-*|xray-rust:masque-*)
      printf '%s\n' "$engine at this pin has no MASQUE CONNECT-IP outbound" ;;
    xray-core:warp-*)
      if [[ "$role" == server ]]; then
        printf '%s\n' "xray-core's MASQUE inbound speaks CONNECT-IP, not WARP's profile"
      else
        printf '%s\n' "xray-core at this pin has no WARP carrier"
      fi ;;
    xray-core-rust:warp-*|sing-box:warp-*|xray-rust:warp-*)
      printf '%s\n' "$engine at this pin has no WARP carrier" ;;
    aerion:vmess-reality-*|aerion:*-encryption-*|shar-core:*-encryption-*)
      printf '%s\n' "$engine at this pin has no VMess REALITY or VLESS encryption field" ;;
    shar-core:*-xhttp-h3-*)
      printf '%s\n' "shar-core at this pin dials XHTTP over TCP, not HTTP/3" ;;
    ours:*-kcp-*|ours:*-quic-*|ours:*-hysteria-*|ours:*-xhttp-h2c-*|ours:*-grpc-multi-*)
      printf '%s\n' "ours at this pin has no KCP, QUIC, VLESS-over-Hysteria, cleartext h2c or gRPC multi-mode transport" ;;
    aerion:*-kcp-*|aerion:*-quic-*|aerion:*-hysteria-*|aerion:*-xhttp-h2c-*|aerion:*-grpc-multi-*)
      printf '%s\n' "aerion at this pin has no KCP, QUIC, VLESS-over-Hysteria, cleartext h2c or gRPC multi-mode transport" ;;
    shar-core:*-kcp-*|shar-core:*-quic-*|shar-core:*-hysteria-*|shar-core:*-xhttp-h2c-*|shar-core:*-httpupgrade-*)
      printf '%s\n' "shar-core at this pin has no KCP, QUIC, VLESS-over-Hysteria, cleartext h2c or HTTPUpgrade transport" ;;
    *)
      return 1 ;;
  esac
  return 0
}

require_fragments() {
  local fragment
  for fragment in "$@"; do
    [[ -n "$fragment" ]] || { echo "::error::empty config fragment" >&2; return 1; }
  done
}

server_config() {
  local port="$3" cover="${4:-}"
  local extra=""
  require_fragments "$1" "$2" || return 1
  local routes="{\"type\": \"field\", \"inboundTag\": [\"matrix-server\"], \"outboundTag\": \"direct\"}"
  if [[ -n "$cover" ]]; then
    extra=", $cover"
    routes="$routes, {\"type\": \"field\", \"inboundTag\": [\"matrix-cover\"], \"outboundTag\": \"direct\"}"
  fi
  cat <<EOF
{"inbounds": [{"tag": "matrix-server", "listen": "127.0.0.1", "port": $port, $1}$extra],
 "outbounds": [{$2}, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"}, $routes]}}
EOF
}

# A routed cell pays for the table it walks: a thousand rules that do not match, then the one that
# sends the sink's own address direct. The bytes on the wire are the raw lane's; the CPU is not.
routed_server_config() {
  server_config "$1" "$2" "$3" "${4:-}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
rules = d.setdefault("routing", {}).setdefault("rules", [])
head, rest = rules[:1], rules[1:]
rules[:] = head + [
    {"type": "field", "domain": [f"no-route-{i}.test"], "outboundTag": "direct"}
    for i in range(1000)
] + [
    {"type": "field", "ip": ["127.0.0.1/32"], "outboundTag": "direct"}
] + rest
print(json.dumps(d, separators=(",", ":")))
'
}

# REALITY's server dials `dest` for the certificate it presents, so the fixture gives it a live
# TLS inbound in the same process instead of a public endpoint the runner would have to reach.
cover_inbound() {
  local port="$1" dir
  dir="$(matrix_tls_dir)" || return 1
  echo "{\"tag\": \"matrix-cover\", \"listen\": \"127.0.0.1\", \"port\": $port, \"protocol\": \"vless\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}], \"decryption\": \"none\"}, \"streamSettings\": {\"network\": \"tcp\", \"security\": \"tls\", \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}}"
}

vless_server() {
  echo "\"protocol\": \"vless\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}], \"decryption\": \"none\"}$1"
}
vless_client() {
  echo "\"tag\": \"proxy\", \"protocol\": \"vless\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $2, \"users\": [{\"id\": \"$UUID\", \"encryption\": \"none\"}]}]}$1"
}
vless_server_encryption() {
  echo "\"protocol\": \"vless\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}], \"decryption\": \"$VLESS_ENC_SERVER\"}$1"
}
vless_client_encryption() {
  echo "\"tag\": \"proxy\", \"protocol\": \"vless\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $2, \"users\": [{\"id\": \"$UUID\", \"encryption\": \"$VLESS_ENC_CLIENT\"}]}]}$1"
}
# The TLS arm's fixture: a self-signed certificate and its key, minted into the ignored target
# tree by the harness at run time, so no private key is ever in the tree and no CA is needed in
# the runner's store. The path is absolute, because the engines do not read it the same way:
# `xray-core` resolves a relative certificate path against its own executable directory rather
# than the directory it was spawned in, so a relative path finds the file for one engine and
# not for another. On Windows the absolute path is the one Windows spells, because a Git-Bash
# path is not one a native engine can open; the pin is hashed off the minted file, so the two
# cannot drift.
matrix_tls_dir() {
  local dir="target/matrix-tls" root
  case "${OS:-}" in
    Windows_NT) root="$(pwd -W 2>/dev/null || pwd)" ;;
    *) root="$(pwd)" ;;
  esac
  dir="$root/$dir"
  "${bench_bin:?no harness binary to mint the fixture}" make-tls --ensure "$dir" || return 1
  echo "$dir"
}

matrix_tls_pin() {
  python3 -c 'import base64, hashlib, sys
pem = open(sys.argv[1]).read()
body = "".join(line for line in pem.splitlines() if line and not line.startswith("-----"))
print(hashlib.sha256(base64.b64decode(body)).hexdigest())' "$1"
}

# WARP pins the edge's SubjectPublicKeyInfo, not the certificate hash.
matrix_tls_spki() {
  python3 scripts/cert_spki.py "$1"
}

# Foxy pins base64 SHA-256 of the edge's SubjectPublicKeyInfo DER.
matrix_tls_spki_digest() {
  python3 -c 'import base64, hashlib, sys
sys.path.insert(0, "scripts")
import cert_spki
spki = cert_spki.spki_of_certificate(cert_spki.pem_der(sys.argv[1]))
print(base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii"))' "$1"
}

matrix_reality_dir() {
  local dir="target/matrix-reality" root
  case "${OS:-}" in
    Windows_NT) root="$(pwd -W 2>/dev/null || pwd)" ;;
    *) root="$(pwd)" ;;
  esac
  dir="$root/$dir"
  mkdir -p "$dir"
  if [[ ! -s "$dir/keys.txt" ]]; then
    local tmp
    tmp="$(mktemp "$dir/.keys.XXXXXX")" || return 1
    "${ferrox_bin:?no ferrox binary to mint the reality keypair}" x25519 >"$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$dir/keys.txt"
  fi
  echo "$dir"
}

matrix_reality_private() {
  sed -n 's/^PrivateKey: //p' "$(matrix_reality_dir)/keys.txt"
}

matrix_reality_public() {
  sed -n 's/^Password (PublicKey): //p' "$(matrix_reality_dir)/keys.txt"
}

matrix_wireguard_dir() {
  local dir="target/matrix-wireguard" root
  case "${OS:-}" in
    Windows_NT) root="$(pwd -W 2>/dev/null || pwd)" ;;
    *) root="$(pwd)" ;;
  esac
  dir="$root/$dir"
  mkdir -p "$dir"
  local pair
  for pair in server server-inner; do
    if [[ ! -s "$dir/$pair.txt" ]]; then
      local tmp
      tmp="$(mktemp "$dir/.$pair.XXXXXX")" || return 1
      "${ferrox_bin:?no ferrox binary to mint the WireGuard keypairs}" x25519 >"$tmp" || { rm -f "$tmp"; return 1; }
      mv -f "$tmp" "$dir/$pair.txt"
    fi
  done
  echo "$dir"
}

matrix_wireguard_key() {
  local file="$1" field="$2" value
  value="$(sed -n "s/^${field}: //p" "$file")" || return 1
  [[ -n "$value" ]] || return 1
  printf '%s\n' "$value"
}

matrix_wireguard_server_private() {
  matrix_wireguard_key "$(matrix_wireguard_dir)/server.txt" PrivateKey
}

matrix_wireguard_server_public() {
  matrix_wireguard_key "$(matrix_wireguard_dir)/server.txt" 'Password (PublicKey)'
}

# One identity per engine: the peer's replay timestamp belongs to a key, and a shared
# key lets one engine's handshake lock every other engine out of the server for its
# retry interval.
matrix_wireguard_engines() {
  printf '%s\n' ferrox aether xray-core sing-box rxray
}

matrix_wireguard_index() {
  local engine="$1" index=0
  for candidate in $(matrix_wireguard_engines); do
    if [[ "$candidate" == "$engine" ]]; then
      printf '%s\n' "$index"
      return 0
    fi
    index=$((index + 1))
  done
  return 1
}

matrix_wireguard_engine_dir() {
  local dir root
  root="$(matrix_wireguard_dir)" || return 1
  [[ -n "$root" ]] || return 1
  dir="$root/$1"
  mkdir -p "$dir" || return 1
  if [[ ! -s "$dir/client.txt" ]]; then
    local tmp
    tmp="$(mktemp "$dir/.client.XXXXXX")" || return 1
    "${ferrox_bin:?no ferrox binary to mint the WireGuard keypairs}" x25519 >"$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$dir/client.txt"
  fi
  echo "$dir"
}

matrix_wireguard_engine_private() {
  matrix_wireguard_key "$(matrix_wireguard_engine_dir "$1")/client.txt" PrivateKey
}

matrix_wireguard_engine_public() {
  matrix_wireguard_key "$(matrix_wireguard_engine_dir "$1")/client.txt" 'Password (PublicKey)'
}

matrix_wireguard_engine_v4() {
  local index
  index="$(matrix_wireguard_index "$1")" || return 1
  printf '10.0.0.%d/32\n' "$((index + 2))"
}

matrix_wireguard_engine_v6() {
  local index
  index="$(matrix_wireguard_index "$1")" || return 1
  printf 'fd00::%d/128\n' "$((index + 2))"
}

# A sharded classic outer hop needs one client key per shard, because the peer's replay
# timestamp belongs to a key. Shard 0 reuses the engine's single outer identity so the
# singular `identity` a single-shard reader (aether) sees is the same peer.
matrix_wireguard_engine_dir_at() {
  local engine="$1" shard="${2:-0}" dir root file="client.txt"
  root="$(matrix_wireguard_dir)" || return 1
  [[ -n "$root" ]] || return 1
  dir="$root/$engine"
  mkdir -p "$dir" || return 1
  [[ "$shard" != 0 ]] && file="client-$shard.txt"
  if [[ ! -s "$dir/$file" ]]; then
    "${ferrox_bin:?no ferrox binary to mint the WireGuard keypairs}" x25519 >"$dir/$file" || return 1
  fi
  echo "$dir/$file"
}

matrix_wireguard_engine_private_at() {
  matrix_wireguard_key "$(matrix_wireguard_engine_dir_at "$1" "$2")" PrivateKey
}

matrix_wireguard_engine_public_at() {
  matrix_wireguard_key "$(matrix_wireguard_engine_dir_at "$1" "$2")" 'Password (PublicKey)'
}

matrix_wireguard_inner_engine_dir() {
  local dir root
  root="$(matrix_wireguard_dir)" || return 1
  [[ -n "$root" ]] || return 1
  dir="$root/$1"
  mkdir -p "$dir" || return 1
  if [[ ! -s "$dir/inner-client.txt" ]]; then
    "${ferrox_bin:?no ferrox binary to mint the WireGuard keypairs}" x25519 >"$dir/inner-client.txt" || return 1
  fi
  echo "$dir"
}

matrix_wireguard_inner_engine_private() {
  matrix_wireguard_key "$(matrix_wireguard_inner_engine_dir "$1")/inner-client.txt" PrivateKey
}

matrix_wireguard_inner_engine_public() {
  matrix_wireguard_key "$(matrix_wireguard_inner_engine_dir "$1")/inner-client.txt" 'Password (PublicKey)'
}

matrix_wireguard_inner_engine_v4() {
  local index
  index="$(matrix_wireguard_index "$1")" || return 1
  printf '10.1.0.%d/32\n' "$((index + 2))"
}

matrix_wireguard_inner_engine_v6() {
  local index
  index="$(matrix_wireguard_index "$1")" || return 1
  printf 'fd01::%d/128\n' "$((index + 2))"
}

# A sharded WARP lane opens one inner WireGuard session per shard, and each session
# needs its own key because the peer's replay timestamp belongs to the key. Shard 0
# reuses the engine's single inner identity so a single-shard reference (aether, which
# reads only the singular `goolIdentity`) still lands on the same peer. The addresses
# live in a separate block from the `2..5` the unsharded lanes use, so a sharded cell
# and an unsharded one never disagree about which address a key owns.
matrix_wireguard_inner_engine_dir_at() {
  local engine="$1" shard="${2:-0}" dir root file="inner-client.txt"
  root="$(matrix_wireguard_dir)" || return 1
  [[ -n "$root" ]] || return 1
  dir="$root/$engine"
  mkdir -p "$dir" || return 1
  [[ "$shard" != 0 ]] && file="inner-client-$shard.txt"
  if [[ ! -s "$dir/$file" ]]; then
    "${ferrox_bin:?no ferrox binary to mint the WireGuard keypairs}" x25519 >"$dir/$file" || return 1
  fi
  echo "$dir/$file"
}

matrix_wireguard_inner_engine_private_at() {
  matrix_wireguard_key "$(matrix_wireguard_inner_engine_dir_at "$1" "$2")" PrivateKey
}

matrix_wireguard_inner_engine_public_at() {
  matrix_wireguard_key "$(matrix_wireguard_inner_engine_dir_at "$1" "$2")" 'Password (PublicKey)'
}

matrix_wireguard_inner_engine_v4_at() {
  local index count="${3:-${MATRIX_GOOL_SHARDS:-1}}"
  index="$(matrix_wireguard_index "$1")" || return 1
  printf '10.1.0.%d/32\n' "$((20 + index * count + ${2:-0}))"
}

matrix_wireguard_inner_engine_v6_at() {
  local index count="${3:-${MATRIX_GOOL_SHARDS:-1}}"
  index="$(matrix_wireguard_index "$1")" || return 1
  printf 'fd01::%d/128\n' "$((20 + index * count + ${2:-0}))"
}

matrix_wireguard_inner_server_private() {
  sed -n 's/^PrivateKey: //p' "$(matrix_wireguard_dir)/server-inner.txt"
}

matrix_wireguard_inner_server_public() {
  sed -n 's/^Password (PublicKey): //p' "$(matrix_wireguard_dir)/server-inner.txt"
}

# The server's TLS: the identity the client is asked to trust.
tls_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"tcp\", \"security\": \"tls\", \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

# The client's TLS: the roots this tree reads, the pin the reference reads, and the
# verify certificate the third reference reads. Each takes the one it knows.
tls_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"tcp\", \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

# TUIC is TLS over QUIC; the ALPN the pins agree on is h3.
tuic_tls_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tuic_tls_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

# The TLS arm of a carried lane: the same identity the tcp arm uses, under the carrier's framing.
tls_ws_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"ws\", \"security\": \"tls\", \"wsSettings\": {\"path\": \"/tunnel\"}, \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_ws_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"ws\", \"security\": \"tls\", \"wsSettings\": {\"path\": \"/tunnel\"}, \"tlsSettings\": {\"serverName\": \"carrier.test\", \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

tls_grpc_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"grpc\", \"grpcSettings\": {\"serviceName\": \"TunnelService\"}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h2\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_grpc_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"grpc\", \"grpcSettings\": {\"serviceName\": \"TunnelService\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h2\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

v2ray_http_settings() {
  echo '"streamSettings": {"network": "http", "httpSettings": {"path": "/tunnel", "host": ["carrier.test"], "method": "POST"}}'
}

tls_v2ray_http_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"http\", \"httpSettings\": {\"path\": \"/tunnel\", \"host\": [\"carrier.test\"], \"method\": \"POST\"}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h2\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_v2ray_http_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"http\", \"httpSettings\": {\"path\": \"/tunnel\", \"host\": [\"carrier.test\"], \"method\": \"POST\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h2\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

tls_v2ray_http_h3_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"h3\", \"httpSettings\": {\"path\": \"/tunnel\", \"host\": [\"carrier.test\"], \"method\": \"POST\"}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_v2ray_http_h3_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"h3\", \"httpSettings\": {\"path\": \"/tunnel\", \"host\": [\"carrier.test\"], \"method\": \"POST\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

reality_server_settings() {
  local network="$1" carrier="$2" dest="${MATRIX_REALITY_DEST:-}"
  if [[ -z "$dest" && -n "${cover:-}" ]]; then dest="127.0.0.1:$cover"; fi
  dest="${dest:-127.0.0.1:9}"
  echo "\"streamSettings\": {\"network\": \"$network\"$carrier, \"security\": \"reality\", \"realitySettings\": {\"dest\": \"$dest\", \"serverNames\": [\"carrier.test\"], \"privateKey\": \"$(matrix_reality_private)\", \"shortIds\": [\"0123456789abcdef\"]}}"
}

reality_client_settings() {
  local network="$1" carrier="$2" fingerprint="${3:-chrome}"
  echo "\"streamSettings\": {\"network\": \"$network\"$carrier, \"security\": \"reality\", \"realitySettings\": {\"serverName\": \"carrier.test\", \"fingerprint\": \"$fingerprint\", \"publicKey\": \"$(matrix_reality_public)\", \"shortId\": \"0123456789abcdef\"}}"
}

kcp_settings() {
  echo '"streamSettings": {"network": "kcp", "kcpSettings": {"mtu": 1350, "tti": 50, "uplinkCapacity": 5, "downlinkCapacity": 20, "congestion": false, "readBufferSize": 2, "writeBufferSize": 2, "header": {"type": "none"}, "seed": "matrix"}}'
}

# QUIC is TLS by definition, and the ALPN is the one every pin reads: h3. xray-core-rust
# otherwise defaults its TLS to h2/http1.1, which a h3-only lane refuses.
quic_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"quic\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}, \"quicSettings\": {}}"
}

quic_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"quic\", \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}, \"quicSettings\": {}}"
}

# MASQUE CONNECT-IP is TLS by definition; the h3 ALPN names the carrier this cell measures.
masque_server_settings() {
  local mode="${1:-h3}" dir stream
  dir="$(matrix_tls_dir)" || return 1
  case "$mode" in
    h1) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\", \"http/1.1\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
    h2) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\", \"h2\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
    h2c) stream="\"network\": \"masque\", \"security\": \"none\"" ;;
    *) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
  esac
  echo "\"protocol\": \"masque\", \"settings\": {\"warp\": true, \"largeSegments\": true, \"users\": [{\"email\": \"matrix@carrier.test\", \"pass\": \"$PASSWORD\"}], \"address\": [\"10.13.0.1/24\", \"fd13::1/64\"]}, \"streamSettings\": {$stream}"
}

# CONNECT-UDP pins one HTTP carrier per cell through the server ALPN and, for h1/h2, a Foxy pin that skips H3.
connect_udp_server_settings() {
  local mode="${1:-h3}" dir stream
  dir="$(matrix_tls_dir)" || return 1
  case "$mode" in
    h1) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"http/1.1\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
    h2) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h2\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
    *) stream="\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}" ;;
  esac
  echo "\"protocol\": \"masque\", \"settings\": {\"largeSegments\": true, \"users\": [{\"email\": \"matrix@carrier.test\", \"pass\": \"$CONNECT_UDP_PASS\"}], \"address\": [\"10.13.0.1/24\", \"fd13::1/64\"]}, \"streamSettings\": {$stream}"
}

masque_inner_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"protocol\": \"masque\", \"settings\": {\"warp\": true, \"users\": [{\"email\": \"matrix@carrier.test\", \"pass\": \"$PASSWORD\"}], \"address\": [\"10.15.0.1/24\", \"fd15::1/64\"]}, \"streamSettings\": {\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

# `MATRIX_XMUX=N` lets concurrent flows spread over N carrier lanes; unset keeps one.
matrix_xmux() {
  local lanes="${MATRIX_XMUX:-}"
  if [[ "$lanes" =~ ^[1-9][0-9]*$ ]]; then
    printf ', "xmux": {"maxConnections": %s}' "$lanes"
  fi
}

masque_client_settings() {
  local port="$1" mode="${2:-h3}" dir pin auth stream xmux
  xmux="$(matrix_xmux)"
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  auth="$(printf '%s' "matrix@carrier.test:$PASSWORD" | base64)"
  case "$mode" in
    h1) stream="\"network\": \"masque\", \"security\": \"tls\", \"masqueSettings\": {\"headers\": {\"Authorization\": \"Basic $auth\"}$xmux}, \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"http/1.1\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}" ;;
    h2) stream="\"network\": \"masque\", \"security\": \"tls\", \"masqueSettings\": {\"headers\": {\"Authorization\": \"Basic $auth\"}$xmux}, \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h2\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}" ;;
    h2c) stream="\"network\": \"masque\", \"security\": \"none\", \"masqueSettings\": {\"headers\": {\"Authorization\": \"Basic $auth\"}$xmux}" ;;
    *) stream="\"network\": \"masque\", \"security\": \"tls\", \"masqueSettings\": {\"headers\": {\"Authorization\": \"Basic $auth\"}$xmux}, \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}" ;;
  esac
  echo "\"tag\": \"proxy\", \"protocol\": \"masque\", \"settings\": {\"address\": \"127.0.0.1\", \"port\": $port, \"largeSegments\": true}, \"streamSettings\": {$stream}"
}

# The Foxy CONNECT-UDP client: an auto carrier tries H3 first, and a leaf pin skips it so h2/h1 wins.
foxy_connect_udp_client_settings() {
  local port="$1" mode="${2:-h3}" dir pin pins=""
  dir="$(matrix_tls_dir)" || return 1
  case "$mode" in
    h1|h2)
      pin="$(matrix_tls_spki_digest "$dir/cert.pem")" || return 1
      pins=", \"spkiPins\": [\"$pin\"]" ;;
  esac
  echo "\"tag\": \"proxy\", \"protocol\": \"foxy\", \"settings\": {\"pass\": \"$CONNECT_UDP_PASS\", \"carrier\": \"auto\", \"edgeAddress\": \"127.0.0.1:$port\", \"caCertFile\": \"$dir/cert.pem\"$pins, \"link\": \"foxy://?host=carrier.test&port=$port\"}"
}

# WARP's MASQUE half against this matrix's own server: the outbound is the warp
# dialect with a pinned mode, a WireGuard half the pinned mode never dials, and
# a stream TLS fixture the Aether adapter alone reads for its client identity.
warp_client_settings() {
  local port="$1" mode="${2:-masque}" extra="${3:-}" key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" pem="MEECAQEwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg==" dir pin xmux
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_spki "$dir/cert.pem")" || return 1
  xmux="$(matrix_xmux)"
  echo "\"tag\": \"proxy\", \"protocol\": \"warp\", \"settings\": {\"mode\": \"$mode\"$extra, \"largeSegments\": true, \"quicV2\": false, \"identity\": {\"deviceId\": \"matrix\", \"token\": \"matrix\", \"wireguard\": {\"privateKey\": \"$key\", \"publicKey\": \"$key\", \"endpoint\": \"192.0.2.1:2408\", \"address\": [\"10.13.0.2/32\", \"fd13::2/128\"], \"reserved\": [0, 0, 0]}, \"masque\": {\"privateKey\": \"$pem\", \"publicKey\": \"$pin\", \"address\": [\"10.13.0.2/32\", \"fd13::2/128\"]}}, \"masque\": {\"address\": \"127.0.0.1\", \"port\": $port, \"serverName\": \"carrier.test\", \"host\": \"carrier.test\", \"path\": \"/\"$xmux}}, \"streamSettings\": {\"network\": \"masque\", \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\", \"usage\": \"verify\"}]}}"
}

httpupgrade_settings() {
  echo '"streamSettings": {"network": "httpupgrade", "httpupgradeSettings": {"path": "/tunnel", "host": "carrier.test"}}'
}

# Early data is a query parameter on the carrier's path: the client writes the first `ed` bytes
# before the upgrade completes and the server holds them until the session is bound.
ws_ed_settings() {
  echo '"streamSettings": {"network": "ws", "wsSettings": {"path": "/tunnel?ed=2048"}}'
}

tls_ws_ed_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"ws\", \"wsSettings\": {\"path\": \"/tunnel?ed=2048\"}, \"security\": \"tls\", \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_ws_ed_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"ws\", \"wsSettings\": {\"path\": \"/tunnel?ed=2048\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

httpupgrade_ed_settings() {
  echo '"streamSettings": {"network": "httpupgrade", "httpupgradeSettings": {"path": "/tunnel?ed=2048", "host": "carrier.test"}}'
}

tls_httpupgrade_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"httpupgrade\", \"httpupgradeSettings\": {\"path\": \"/tunnel\", \"host\": \"carrier.test\"}, \"security\": \"tls\", \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_httpupgrade_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"httpupgrade\", \"httpupgradeSettings\": {\"path\": \"/tunnel\", \"host\": \"carrier.test\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

tls_httpupgrade_ed_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"httpupgrade\", \"httpupgradeSettings\": {\"path\": \"/tunnel?ed=2048\", \"host\": \"carrier.test\"}, \"security\": \"tls\", \"tlsSettings\": {\"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_httpupgrade_ed_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"httpupgrade\", \"httpupgradeSettings\": {\"path\": \"/tunnel?ed=2048\", \"host\": \"carrier.test\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

grpc_multi_settings() {
  echo '"streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "TunnelService", "multiMode": true}}'
}

tls_grpc_multi_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"grpc\", \"grpcSettings\": {\"serviceName\": \"TunnelService\", \"multiMode\": true}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h2\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_grpc_multi_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"grpc\", \"grpcSettings\": {\"serviceName\": \"TunnelService\", \"multiMode\": true}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h2\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

xhttp_h1_settings() {
  local mode="$1"
  echo "\"streamSettings\": {\"network\": \"xhttp\", \"xhttpSettings\": {\"path\": \"/share\", \"mode\": \"$mode\"}}"
}

# xHTTP over TLS: the ALPN is what decides H1 from H2; the carrier's own mode stays independent.
tls_xhttp_server_settings() {
  local mode="$1" alpn="$2" dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"xhttp\", \"xhttpSettings\": {\"path\": \"/share\", \"mode\": \"$mode\"}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"$alpn\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

tls_xhttp_client_settings() {
  local mode="$1" alpn="$2" xmux="${3:-}" dir pin extra=""
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  if [[ "$xmux" == xmux ]]; then
    extra=', "xmux": {"maxConnections": 4, "cMaxReuseTimes": 64, "hMaxRequestTimes": 600, "hMaxReusableSecs": 1800}'
  fi
  echo "\"streamSettings\": {\"network\": \"xhttp\", \"xhttpSettings\": {\"path\": \"/share\", \"mode\": \"$mode\"$extra}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"$alpn\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

hysteria_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"streamSettings\": {\"network\": \"hysteria\", \"hysteriaSettings\": {\"version\": 2, \"auth\": \"$HYSTERIA_AUTH\"}, \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"h3\"], \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

hysteria_client_settings() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"streamSettings\": {\"network\": \"hysteria\", \"hysteriaSettings\": {\"version\": 2, \"auth\": \"$HYSTERIA_AUTH\"}, \"security\": \"tls\", \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"h3\"], \"caCertFile\": \"$dir/cert.pem\", \"pinnedPeerCertSha256\": \"$pin\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"usage\": \"verify\"}]}}"
}

hysteria_v1_server_settings() {
  local dir
  dir="$(matrix_tls_dir)" || return 1
  echo "\"protocol\": \"hysteria\", \"settings\": {\"version\": 1, \"users\": [{\"auth\": \"$HYSTERIA_AUTH\"}]}, \"streamSettings\": {\"network\": \"hysteria\", \"security\": \"tls\", \"tlsSettings\": {\"alpn\": [\"hysteria\"], \"obfs\": \"$HYSTERIA_V1_OBFS\", \"certificates\": [{\"certificateFile\": \"$dir/cert.pem\", \"keyFile\": \"$dir/key.pem\"}]}}"
}

hysteria_v1_client_settings() {
  local dir port="$1"
  dir="$(matrix_tls_dir)" || return 1
  echo "\"tag\": \"proxy\", \"protocol\": \"hysteria\", \"settings\": {\"version\": 1, \"address\": \"127.0.0.1\", \"port\": $port, \"auth\": \"$HYSTERIA_AUTH\"}, \"streamSettings\": {\"network\": \"hysteria\", \"security\": \"tls\", \"hysteriaSettings\": {\"version\": 1, \"auth\": \"$HYSTERIA_AUTH\"}, \"tlsSettings\": {\"serverName\": \"carrier.test\", \"alpn\": [\"hysteria\"], \"caCertFile\": \"$dir/cert.pem\", \"obfs\": \"$HYSTERIA_V1_OBFS\"}}"
}

slipstream_server() {
  local dir target="${1:-5201}"
  dir="$(matrix_tls_dir)" || return 1
  echo "\"protocol\": \"slipstream\", \"settings\": {\"domain\": \"slipstream.test\", \"targetAddress\": \"127.0.0.1:$target\", \"perStreamDestinations\": true, \"cert\": \"$dir/cert.pem\", \"key\": \"$dir/key.pem\"}"
}

slipstream_client() {
  local dir port="$1"
  dir="$(matrix_tls_dir)" || return 1
  echo "\"tag\": \"proxy\", \"protocol\": \"slipstream\", \"settings\": {\"domain\": \"slipstream.test\", \"address\": \"127.0.0.1\", \"port\": $port, \"resolvers\": [\"127.0.0.1:$port\"], \"perStreamDestinations\": true, \"serverName\": \"carrier.test\", \"caCert\": \"$dir/cert.pem\"}"
}

wireguard_server() {
  local peers="" engine peer public v4 v6 secret
  secret="$(matrix_wireguard_server_private)" || return 1
  for engine in $(matrix_wireguard_engines); do
    public="$(matrix_wireguard_engine_public "$engine")" || return 1
    v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
    v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
    peer="{\"publicKey\": \"$public\", \"allowedIPs\": [\"$v4\", \"$v6\"]}"
    peers+="${peers:+,}$peer"
  done
  echo "\"protocol\": \"wireguard\", \"settings\": {\"secretKey\": \"$secret\", \"address\": [\"10.0.0.1/32\", \"fd00::1/128\"], \"mtu\": 1420, \"peers\": [$peers]}"
}

wireguard_client() {
  local port="$1" engine="${2:-ferrox}" kernel="${3:-true}" secret v4 v6 server
  secret="$(matrix_wireguard_engine_private "$engine")" || return 1
  v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
  v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
  server="$(matrix_wireguard_server_public)" || return 1
  echo "\"tag\": \"proxy\", \"protocol\": \"wireguard\", \"settings\": {\"isClient\": true, \"largeSegments\": true, \"noKernelTun\": $kernel, \"secretKey\": \"$secret\", \"address\": [\"$v4\", \"$v6\"], \"mtu\": 1420, \"peers\": [{\"publicKey\": \"$server\", \"endpoint\": \"127.0.0.1:$port\", \"allowedIPs\": [\"0.0.0.0/0\", \"::/0\"]}]}"
}

wireguard_kernel_client() {
  wireguard_client "$1" "${2:-ferrox}" false
}

# The outer hop of the WireGuard-in-WireGuard lane: one identity per engine, since
# the peer's replay timestamp belongs to a key and a shared one stalls the next engine.
wireguard_classic_server() {
  local peers="" engine public v4 v6 peer
  for engine in $(matrix_wireguard_engines); do
    public="$(matrix_wireguard_engine_public "$engine")" || return 1
    v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
    v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
    peer="{\"publicKey\": \"$public\", \"allowedIPs\": [\"$v4\", \"$v6\"]}"
    peers+="${peers:+,}$peer"
  done
  echo "\"protocol\": \"wireguard\", \"settings\": {\"secretKey\": \"$(matrix_wireguard_server_private)\", \"address\": [\"10.0.0.1/32\", \"fd00::1/128\"], \"mtu\": 1280, \"peers\": [$peers]}"
}

# One outer inbound per shard. Every engine lands on shard 0, matching the unsharded
# peer set; higher shards carry ferrox alone, the only engine that opens more than one.
wireguard_classic_server_shard() {
  local shard="$1" peers="" engines="ferrox" engine public v4 v6 peer
  [[ "$shard" == 0 ]] && engines="$(matrix_wireguard_engines)"
  for engine in $engines; do
    public="$(matrix_wireguard_engine_public_at "$engine" "$shard")" || return 1
    v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
    v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
    peer="{\"publicKey\": \"$public\", \"allowedIPs\": [\"$v4\", \"$v6\"]}"
    peers+="${peers:+,}$peer"
  done
  echo "\"protocol\": \"wireguard\", \"settings\": {\"secretKey\": \"$(matrix_wireguard_server_private)\", \"address\": [\"10.0.0.1/32\", \"fd00::1/128\"], \"mtu\": 1280, \"peers\": [$peers]}"
}

# The inner hop of a nested WARP tunnel: a second WireGuard device, reachable
# only through the outer carrier, with one identity per engine so a handshake
# from one engine cannot advance the replay state the next engine reads.
wireguard_inner_server() {
  local peers="" engine public v4 v6 peer
  for engine in $(matrix_wireguard_engines); do
    public="$(matrix_wireguard_inner_engine_public "$engine")" || return 1
    v4="$(matrix_wireguard_inner_engine_v4 "$engine")" || return 1
    v6="$(matrix_wireguard_inner_engine_v6 "$engine")" || return 1
    peer="{\"publicKey\": \"$public\", \"allowedIPs\": [\"$v4\", \"$v6\"]}"
    peers+="${peers:+,}$peer"
  done
  echo "\"protocol\": \"wireguard\", \"settings\": {\"secretKey\": \"$(matrix_wireguard_inner_server_private)\", \"address\": [\"10.1.0.1/32\", \"fd01::1/128\"], \"mtu\": 1280, \"peers\": [$peers]}"
}

# One inner inbound per shard. Every engine lands on shard 0, matching the unsharded
# peer set; higher shards carry ferrox alone, the only engine that opens more than one.
wireguard_inner_server_shard() {
  local shard="$1" shards="${2:-${MATRIX_GOOL_SHARDS:-1}}" peers="" engines="ferrox" engine public v4 v6 peer
  [[ "$shard" == 0 ]] && engines="$(matrix_wireguard_engines)"
  for engine in $engines; do
    public="$(matrix_wireguard_inner_engine_public_at "$engine" "$shard")" || return 1
    v4="$(matrix_wireguard_inner_engine_v4_at "$engine" "$shard" "$shards")" || return 1
    v6="$(matrix_wireguard_inner_engine_v6_at "$engine" "$shard" "$shards")" || return 1
    peer="{\"publicKey\": \"$public\", \"allowedIPs\": [\"$v4\", \"$v6\"]}"
    peers+="${peers:+,}$peer"
  done
  echo "\"protocol\": \"wireguard\", \"settings\": {\"secretKey\": \"$(matrix_wireguard_inner_server_private)\", \"address\": [\"10.1.0.1/32\", \"fd01::1/128\"], \"mtu\": 1280, \"peers\": [$peers]}"
}

wireguard_identity() {
  local private="$1" public="$2" endpoint="$3" v4="$4" v6="$5"
  echo "{\"deviceId\": \"matrix\", \"token\": \"matrix\", \"wireguard\": {\"privateKey\": \"$private\", \"publicKey\": \"$public\", \"endpoint\": \"$endpoint\", \"address\": [\"$v4/32\", \"$v6/128\"], \"reserved\": [0, 0, 0]}}"
}

nested_server_config() {
  local port="$1" inner_port="$2" outer="$3" inner="$4" client="$5" inner_listen="${6:-127.0.0.1}"
  require_fragments "$outer" "$inner" "$client" || return 1
  cat <<EOF
{"inbounds": [{"tag": "matrix-server", "listen": "127.0.0.1", "port": $port, $outer}, {"tag": "matrix-inner", "listen": "$inner_listen", "port": $inner_port, $inner}],
 "outbounds": [{$client}, {"tag": "inner", "protocol": "freedom", "settings": {"redirect": "$inner_listen:$inner_port"}}, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"}, {"type": "field", "inboundTag": ["matrix-server"], "outboundTag": "inner"}, {"type": "field", "inboundTag": ["matrix-inner"], "outboundTag": "direct"}]}}
EOF
}

# N independent (outer, inner) inbound pairs on consecutive ports. Each pair is its own
# relay and its own stack, so a shard's loss and its one thread are isolated from the
# others; the outer of shard i forwards to the inner of shard i and nowhere else.
nested_server_config_sharded() {
  local shards="$1" port="$2" inner_port="$3" client="$4"
  local i outer inbounds="" outbounds="" rules="" inner
  require_fragments "$client" || return 1
  outer="$(masque_server_settings)"
  for ((i = 0; i < shards; i++)); do
    inner="$(wireguard_inner_server_shard "$i" "$shards")" || return 1
    inbounds+="${inbounds:+,}{\"tag\": \"matrix-server-$i\", \"listen\": \"127.0.0.1\", \"port\": $((port + i)), $outer}, {\"tag\": \"matrix-inner-$i\", \"listen\": \"127.0.0.1\", \"port\": $((inner_port + i)), $inner}"
    outbounds+="${outbounds:+,}{\"tag\": \"inner-$i\", \"protocol\": \"freedom\", \"settings\": {\"redirect\": \"127.0.0.1:$((inner_port + i))\"}}"
    rules+="${rules:+,}{\"type\": \"field\", \"inboundTag\": [\"matrix-server-$i\"], \"outboundTag\": \"inner-$i\"}, {\"type\": \"field\", \"inboundTag\": [\"matrix-inner-$i\"], \"outboundTag\": \"direct\"}"
  done
  cat <<EOF
{"inbounds": [$inbounds],
 "outbounds": [{$client}, $outbounds, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"}, $rules]}}
EOF
}

# N independent (outer, inner) WireGuard pairs on consecutive ports, one relay and one stack
# per shard. Shard i's outer forwards to shard i's inner and nowhere else, so a shard's
# crypto and its one thread are isolated from the others.
nested_classic_config_sharded() {
  local shards="$1" port="$2" inner_port="$3" client="$4"
  local i outer inbounds="" outbounds="" rules="" inner
  require_fragments "$client" || return 1
  for ((i = 0; i < shards; i++)); do
    outer="$(wireguard_classic_server_shard "$i")" || return 1
    inner="$(wireguard_inner_server_shard "$i" "$shards")" || return 1
    inbounds+="${inbounds:+,}{\"tag\": \"matrix-server-$i\", \"listen\": \"127.0.0.1\", \"port\": $((port + i)), $outer}, {\"tag\": \"matrix-inner-$i\", \"listen\": \"127.0.0.2\", \"port\": $((inner_port + i)), $inner}"
    outbounds+="${outbounds:+,}{\"tag\": \"inner-$i\", \"protocol\": \"freedom\", \"settings\": {\"redirect\": \"127.0.0.2:$((inner_port + i))\"}}"
    rules+="${rules:+,}{\"type\": \"field\", \"inboundTag\": [\"matrix-server-$i\"], \"outboundTag\": \"inner-$i\"}, {\"type\": \"field\", \"inboundTag\": [\"matrix-inner-$i\"], \"outboundTag\": \"direct\"}"
  done
  cat <<EOF
{"inbounds": [$inbounds],
 "outbounds": [{$client}, $outbounds, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"}, $rules]}}
EOF
}

warp_classic_client_settings() {
  local outer_port="$1" inner_port="$2" engine="${3:-ferrox}"
  local shards="${4:-${MATRIX_GOOL_SHARDS:-1}}" i id outers="" inners="" first_outer="" first_inner=""
  local outer_private outer_v4 outer_v6 inner_private inner_v4 inner_v6
  if (( shards > 1 )); then
    for ((i = 0; i < shards; i++)); do
      outer_private="$(matrix_wireguard_engine_private_at "$engine" "$i")" || return 1
      outer_v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
      outer_v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
      inner_private="$(matrix_wireguard_inner_engine_private_at "$engine" "$i")" || return 1
      inner_v4="$(matrix_wireguard_inner_engine_v4_at "$engine" "$i" "$shards")" || return 1
      inner_v6="$(matrix_wireguard_inner_engine_v6_at "$engine" "$i" "$shards")" || return 1
      id="$(wireguard_identity "$outer_private" "$(matrix_wireguard_server_public)" "127.0.0.1:$((outer_port + i))" "${outer_v4%/32}" "${outer_v6%/128}")"
      outers+="${outers:+,}$id"
      [[ "$i" == 0 ]] && first_outer="$id"
      id="$(wireguard_identity "$inner_private" "$(matrix_wireguard_inner_server_public)" "127.0.0.2:$((inner_port + i))" "${inner_v4%/32}" "${inner_v6%/128}")"
      inners+="${inners:+,}$id"
      [[ "$i" == 0 ]] && first_inner="$id"
    done
    echo "\"tag\": \"proxy\", \"protocol\": \"warp\", \"settings\": {\"mode\": \"gool-classic\", \"identity\": $first_outer, \"wiwIdentities\": [$outers], \"goolIdentity\": $first_inner, \"goolIdentities\": [$inners], \"wiwOuter\": \"127.0.0.1:$outer_port\", \"wiwInner\": \"127.0.0.2:$inner_port\", \"mtu\": 1280}"
    return
  fi
  outer_private="$(matrix_wireguard_engine_private "$engine")" || return 1
  outer_v4="$(matrix_wireguard_engine_v4 "$engine")" || return 1
  outer_v6="$(matrix_wireguard_engine_v6 "$engine")" || return 1
  inner_private="$(matrix_wireguard_inner_engine_private "$engine")" || return 1
  inner_v4="$(matrix_wireguard_inner_engine_v4 "$engine")" || return 1
  inner_v6="$(matrix_wireguard_inner_engine_v6 "$engine")" || return 1
  echo "\"tag\": \"proxy\", \"protocol\": \"warp\", \"settings\": {\"mode\": \"gool-classic\", \"identity\": $(wireguard_identity "$outer_private" "$(matrix_wireguard_server_public)" "127.0.0.1:$outer_port" "${outer_v4%/32}" "${outer_v6%/128}"), \"goolIdentity\": $(wireguard_identity "$inner_private" "$(matrix_wireguard_inner_server_public)" "127.0.0.2:$inner_port" "${inner_v4%/32}" "${inner_v6%/128}"), \"wiwOuter\": \"127.0.0.1:$outer_port\", \"wiwInner\": \"127.0.0.2:$inner_port\", \"mtu\": 1280}"
}

warp_gool_client_settings() {
  local outer_port="$1" inner_port="$2" engine="${3:-ferrox}"
  local shards="${4:-${MATRIX_GOOL_SHARDS:-1}}" i ids="" first="" extra
  local inner_private inner_v4 inner_v6 id
  for ((i = 0; i < shards; i++)); do
    inner_private="$(matrix_wireguard_inner_engine_private_at "$engine" "$i")" || return 1
    inner_v4="$(matrix_wireguard_inner_engine_v4_at "$engine" "$i" "$shards")" || return 1
    inner_v6="$(matrix_wireguard_inner_engine_v6_at "$engine" "$i" "$shards")" || return 1
    id="$(wireguard_identity "$inner_private" "$(matrix_wireguard_inner_server_public)" "127.0.0.1:$((inner_port + i))" "${inner_v4%/32}" "${inner_v6%/128}")"
    ids+="${ids:+,}$id"
    [[ "$i" == 0 ]] && first="$id"
  done
  extra=", \"goolIdentity\": $first, \"goolIdentities\": [$ids], \"goolPeer\": \"127.0.0.1:$inner_port\""
  warp_client_settings "$outer_port" gool "$extra"
}

warp_mim_client_settings() {
  local outer_port="$1" inner_port="$2" dir pin key pem extra
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_spki "$dir/cert.pem")" || return 1
  key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
  pem="MEECAQEwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCBCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQg=="
  extra=", \"mimIdentity\": {\"deviceId\": \"matrix\", \"token\": \"matrix\", \"wireguard\": {\"privateKey\": \"$key\", \"publicKey\": \"$key\", \"endpoint\": \"192.0.2.2:2408\", \"address\": [\"10.15.0.2/32\", \"fd15::2/128\"], \"reserved\": [0, 0, 0]}, \"masque\": {\"privateKey\": \"$pem\", \"publicKey\": \"$pin\", \"address\": [\"10.15.0.2/32\", \"fd15::2/128\"]}}, \"mimOuter\": \"127.0.0.1:$outer_port\", \"mimInner\": \"127.0.0.2:$inner_port\""
  warp_client_settings "$outer_port" mim "$extra"
}

vless_server_vision() {
  echo "\"protocol\": \"vless\", \"settings\": {\"clients\": [{\"id\": \"$UUID\", \"flow\": \"xtls-rprx-vision\"}], \"decryption\": \"none\"}$1"
}

vless_client_vision() {
  echo "\"tag\": \"proxy\", \"protocol\": \"vless\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $2, \"users\": [{\"id\": \"$UUID\", \"encryption\": \"none\", \"flow\": \"xtls-rprx-vision\"}]}]}$1"
}

stream_json() {
  case "$1" in
    tcp) echo '"streamSettings": {"network": "tcp"}' ;;
    ws) echo '"streamSettings": {"network": "ws", "wsSettings": {"path": "/tunnel"}}' ;;
    grpc) echo '"streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "TunnelService"}}' ;;
    xhttp) echo '"streamSettings": {"network": "xhttp", "xhttpSettings": {"path": "/share"}}' ;;
    xhttp-h2c) echo '"streamSettings": {"network": "xhttp", "security": "none", "xhttpSettings": {"path": "/share", "h2c": true}}' ;;
  esac
}

# VMess, Trojan and both Shadowsocks dialects share one carrier surface. The carrier token is
# read from the scenario id, so a protocol adds a carrier with one case arm rather than one per
# protocol, and the scenario list can grow without the config table growing with it.
carrier_of() {
  case "$1" in
    *-tls-httpupgrade-ed-*) echo tls-httpupgrade-ed ;;
    *-tls-httpupgrade-*) echo tls-httpupgrade ;;
    *-httpupgrade-ed-*) echo httpupgrade-ed ;;
    *-httpupgrade-*) echo httpupgrade ;;
    snell-obfs-http-raw-*) return 1 ;;
    *-tls-http-h3-*) echo tls-http-h3 ;;
    *-tls-http-*) echo tls-http ;;
    *-http-*) echo http ;;
    *-tls-ws-ed-*) echo tls-ws-ed ;;
    *-ws-ed-*) echo ws-ed ;;
    *-tls-ws-*) echo tls-ws ;;
    *-ws-*) echo ws ;;
    *-tls-grpc-multi-*) echo tls-grpc-multi ;;
    *-grpc-multi-*) echo grpc-multi ;;
    *-tls-grpc-*) echo tls-grpc ;;
    *-grpc-*) echo grpc ;;
    *-tls-xhttp-h3-*) echo tls-xhttp-h3 ;;
    *-tls-xhttp-h2-*) echo tls-xhttp-h2 ;;
    *-tls-xhttp-h1-*) echo tls-xhttp-h1 ;;
    *-xhttp-streamone-*) echo xhttp-streamone ;;
    *-xhttp-streamup-*) echo xhttp-streamup ;;
    *-xhttp-packets-*) echo xhttp-packets ;;
    *-xhttp-h2c-*) echo xhttp-h2c ;;
    *-xhttp-*) echo xhttp ;;
    *-reality-raw-*) echo reality-raw ;;
    *-tls-raw-*) echo tls-raw ;;
    *-kcp-*) echo kcp ;;
    *-quic-*) echo quic ;;
    *-hysteria-*) echo hysteria ;;
    *-raw-*) echo raw ;;
    *) return 1 ;;
  esac
}

carrier_server_stream() {
  carrier_stream "$1" server
}

carrier_stream() {
  local carrier="$1" role="$2"
  case "$carrier" in
    raw) stream_json tcp ;;
    tls-raw) if [[ "$role" == server ]]; then tls_server_settings; else tls_client_settings; fi ;;
    ws) stream_json ws ;;
    tls-ws) if [[ "$role" == server ]]; then tls_ws_server_settings; else tls_ws_client_settings; fi ;;
    ws-ed) ws_ed_settings ;;
    tls-ws-ed) if [[ "$role" == server ]]; then tls_ws_ed_server_settings; else tls_ws_ed_client_settings; fi ;;
    httpupgrade) httpupgrade_settings ;;
    tls-httpupgrade) if [[ "$role" == server ]]; then tls_httpupgrade_server_settings; else tls_httpupgrade_client_settings; fi ;;
    httpupgrade-ed) httpupgrade_ed_settings ;;
    tls-httpupgrade-ed) if [[ "$role" == server ]]; then tls_httpupgrade_ed_server_settings; else tls_httpupgrade_ed_client_settings; fi ;;
    http) v2ray_http_settings ;;
    tls-http) if [[ "$role" == server ]]; then tls_v2ray_http_server_settings; else tls_v2ray_http_client_settings; fi ;;
    tls-http-h3) if [[ "$role" == server ]]; then tls_v2ray_http_h3_server_settings; else tls_v2ray_http_h3_client_settings; fi ;;
    grpc) stream_json grpc ;;
    tls-grpc) if [[ "$role" == server ]]; then tls_grpc_server_settings; else tls_grpc_client_settings; fi ;;
    grpc-multi) grpc_multi_settings ;;
    tls-grpc-multi) if [[ "$role" == server ]]; then tls_grpc_multi_server_settings; else tls_grpc_multi_client_settings; fi ;;
    xhttp) stream_json xhttp ;;
    xhttp-h2c) stream_json xhttp-h2c ;;
    tls-xhttp-h1) if [[ "$role" == server ]]; then tls_xhttp_server_settings auto http/1.1; else tls_xhttp_client_settings auto http/1.1; fi ;;
    tls-xhttp-h2) if [[ "$role" == server ]]; then tls_xhttp_server_settings auto h2; else tls_xhttp_client_settings auto h2; fi ;;
    tls-xhttp-h3) if [[ "$role" == server ]]; then tls_xhttp_server_settings auto h3; else tls_xhttp_client_settings auto h3; fi ;;
    xhttp-streamone) xhttp_h1_settings stream-one ;;
    xhttp-streamup) xhttp_h1_settings stream-up ;;
    xhttp-packets) xhttp_h1_settings packet-up ;;
    kcp) kcp_settings ;;
    quic) if [[ "$role" == server ]]; then quic_server_settings; else quic_client_settings; fi ;;
    hysteria) if [[ "$role" == server ]]; then hysteria_server_settings; else hysteria_client_settings; fi ;;
    *) echo "::error::unknown carrier $carrier" >&2; return 1 ;;
  esac
}

vmess_server() { echo "\"protocol\": \"vmess\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}]}"; }
vmess_client() { echo "\"tag\": \"proxy\", \"protocol\": \"vmess\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"users\": [{\"id\": \"$UUID\", \"security\": \"auto\"}]}]}" ; }
anytls_server() { echo "\"protocol\": \"anytls\", \"settings\": {\"users\": [{\"password\": \"$ANYTLS_PASSWORD\"}]}"; }
anytls_client() { echo "\"tag\": \"proxy\", \"protocol\": \"anytls\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"password\": \"$ANYTLS_PASSWORD\"}]}"; }
snell_server() {
  local version="$1" settings="\"version\": $1, \"psk\": \"$SNELL_PSK\""
  if [[ -n "${2:-}" ]]; then settings+=", \"obfs_mode\": \"${2}\""; fi
  echo "\"protocol\": \"snell\", \"settings\": {$settings}"
}
snell_client() {
  local version="$1" port="$2" settings="\"version\": $1, \"psk\": \"$SNELL_PSK\""
  if [[ -n "${3:-}" ]]; then settings+=", \"obfs_mode\": \"${3}\""; fi
  echo "\"tag\": \"proxy\", \"protocol\": \"snell\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port}], $settings}"
}
shadowtls_variant() {
  case "$1" in
    shadowtls-v1-*) echo v1 ;;
    shadowtls-v2-*) echo v2 ;;
    shadowtls-strict-*) echo strict ;;
    shadowtls-sni-*) echo sni ;;
    shadowtls-detour-*) echo detour ;;
    *) echo v3 ;;
  esac
}

shadowtls_version() {
  case "$1" in
    v1) echo 1 ;;
    v2) echo 2 ;;
    *) echo 3 ;;
  esac
}

shadowtls_server() {
  local cover="$1" version="$2" variant="$3" settings handshake
  settings="\"version\": $version"
  if [[ "$version" == 2 ]]; then
    settings+=", \"password\": \"$SHADOWTLS_PASSWORD\""
  elif [[ "$version" == 3 ]]; then
    settings+=", \"users\": [{\"password\": \"$SHADOWTLS_PASSWORD\"}]"
  fi
  if [[ "$variant" == strict ]]; then
    settings+=", \"strict_mode\": true"
  fi
  handshake="\"server\": \"127.0.0.1\", \"server_port\": $cover"
  if [[ "$variant" == detour ]]; then
    handshake+=", \"detour\": \"direct\""
  fi
  settings+=", \"handshake\": {$handshake}"
  if [[ "$variant" == sni ]]; then
    settings+=", \"handshake_for_server_name\": {\"carrier.test\": {\"server\": \"127.0.0.1\", \"server_port\": $cover}}"
  fi
  echo "\"protocol\": \"shadowtls\", \"settings\": {$settings}"
}

shadowtls_proxy_client() { echo "\"tag\": \"proxy\", \"protocol\": \"trojan\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"password\": \"$PASSWORD\"}]}, \"streamSettings\": {\"network\": \"tcp\", \"sockopt\": {\"dialerProxy\": \"shadowtls\"}}"; }

shadowtls_client() {
  local port="$1" version="$2" settings
  settings="\"address\": \"127.0.0.1\", \"port\": $port, \"version\": $version"
  if [[ "$version" != 1 ]]; then
    settings+=", \"password\": \"$SHADOWTLS_PASSWORD\""
  fi
  echo "\"tag\": \"shadowtls\", \"protocol\": \"shadowtls\", \"settings\": {\"servers\": [{$settings}]}, $(tls_client_settings)"
}

shadowtls_server_config() {
  local id="$1" port="$2" cover="$3" inner="$4" variant version cover_json
  variant="$(shadowtls_variant "$id")"
  version="$(shadowtls_version "$variant")"
  cover_json="$(cover_inbound "$cover")"
  cat <<EOF
{"inbounds": [{"tag": "matrix-server", "listen": "127.0.0.1", "port": $port, $(shadowtls_server "$cover" "$version" "$variant"), "detour": "matrix-inner"},
  {"tag": "matrix-inner", "listen": "127.0.0.1", "port": $inner, $(trojan_server)},
  $cover_json],
 "outbounds": [{$(shadowtls_proxy_client "$inner")}, {$(shadowtls_client "$port" "$version")}, {"tag": "direct", "protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"},
   {"type": "field", "inboundTag": ["matrix-inner"], "outboundTag": "direct"},
   {"type": "field", "inboundTag": ["matrix-cover"], "outboundTag": "direct"}]}}
EOF
}
tuic_server() { echo "\"protocol\": \"tuic\", \"settings\": {\"users\": [{\"uuid\": \"$UUID\", \"password\": \"$TUIC_PASSWORD\"}]}"; }
tuic_client() { echo "\"tag\": \"proxy\", \"protocol\": \"tuic\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"uuid\": \"$UUID\", \"password\": \"$TUIC_PASSWORD\"}]}"; }
juicity_server() { echo "\"protocol\": \"juicity\", \"settings\": {\"users\": [{\"uuid\": \"$UUID\", \"password\": \"$JUICITY_PASSWORD\"}]}"; }
juicity_client() {
  local dir pin
  dir="$(matrix_tls_dir)" || return 1
  pin="$(matrix_tls_pin "$dir/cert.pem")" || return 1
  echo "\"tag\": \"proxy\", \"protocol\": \"juicity\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"uuid\": \"$UUID\", \"password\": \"$JUICITY_PASSWORD\", \"pinned_certchain_sha256\": \"$pin\"}]}"
}
trojan_server() { echo "\"protocol\": \"trojan\", \"settings\": {\"clients\": [{\"password\": \"$PASSWORD\"}]}"; }
trojan_client() { echo "\"tag\": \"proxy\", \"protocol\": \"trojan\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"password\": \"$PASSWORD\"}]}"; }
shadowsocks_server() { echo "\"protocol\": \"shadowsocks\", \"settings\": {\"method\": \"aes-256-gcm\", \"password\": \"$SS_PASSWORD\", \"network\": \"tcp,udp\"}"; }
shadowsocks_client() { echo "\"tag\": \"proxy\", \"protocol\": \"shadowsocks\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"method\": \"aes-256-gcm\", \"password\": \"$SS_PASSWORD\"}]}"; }
shadowsocks2022_server() { echo "\"protocol\": \"shadowsocks\", \"settings\": {\"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"$SS2022_PASSWORD\", \"network\": \"tcp,udp\"}"; }
shadowsocks2022_client() { echo "\"tag\": \"proxy\", \"protocol\": \"shadowsocks\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"$SS2022_PASSWORD\"}]}"; }

mux_json() {
  echo '"mux": {"enabled": true, "concurrency": 8, "xudpConcurrency": 8, "xudpProxyUDP443": "reject"}'
}

# One function per protocol family; the carrier decides the stream layer, so no protocol needs a
# case arm per carrier.
protocol_scenario() {
  local proto="$1" carrier="$2" port="$3" cover="${4:-}" mux="${5:-}" srv cli srv_stream cli_stream cover_json=""
  case "$proto" in
    vless) srv="$(vless_server "")"; cli="$(vless_client "" "$port")" ;;
    vmess) srv="$(vmess_server)"; cli="$(vmess_client "$port")" ;;
    trojan) srv="$(trojan_server)"; cli="$(trojan_client "$port")" ;;
    shadowsocks) srv="$(shadowsocks_server)"; cli="$(shadowsocks_client "$port")" ;;
    shadowsocks2022) srv="$(shadowsocks2022_server)"; cli="$(shadowsocks2022_client "$port")" ;;
    *) echo "::error::unknown protocol $proto" >&2; return 1 ;;
  esac
  case "$carrier" in
    kcp | hysteria | tls-xhttp-h3 | quic) srv="${srv/\"network\": \"tcp,udp\"/\"network\": \"tcp\"}" ;;
  esac
  if [[ "$mux" == mux ]]; then cli="$cli, $(mux_json)"; fi
  if [[ "$carrier" == reality-raw ]]; then
    srv_stream="$(reality_server_settings tcp "")"
    cli_stream="$(reality_client_settings tcp "")"
    if [[ -n "$cover" ]]; then cover_json="$(cover_inbound "$cover")"; fi
  else
    srv_stream="$(carrier_server_stream "$carrier")" || return 1
    cli_stream="$(carrier_stream "$carrier" client)" || return 1
  fi
  server_config "$srv, $srv_stream" "$cli, $cli_stream" "$port" "$cover_json"
}

dispatch_protocol() {
  local proto="$1" id="$2" port="$3" cover="${4:-}" carrier
  carrier="$(carrier_of "$id")" || {
    echo "::error::$id names no carrier this matrix knows" >&2
    return 1
  }
  protocol_scenario "$proto" "$carrier" "$port" "$cover"
}

socks_server() { echo "\"protocol\": \"socks\", \"settings\": {\"auth\": \"noauth\", \"udp\": true}"; }
socks_client() { echo "\"tag\": \"proxy\", \"protocol\": \"socks\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1}]}"; }
http_server() { echo "\"protocol\": \"http\", \"settings\": {}"; }
http_client() { echo "\"tag\": \"proxy\", \"protocol\": \"http\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1}]}"; }
ssh_server() { echo "\"protocol\": \"socks\", \"settings\": {\"auth\": \"noauth\"}"; }
ssh_client() {
  echo "\"tag\": \"proxy\", \"protocol\": \"ssh\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"user\": \"${MATRIX_SSH_USER:-root}\", \"private_key_path\": \"${MATRIX_SSH_KEY:?matrix ssh key is unset}\"}]}"
}
sstp_server() {
  echo "\"protocol\": \"sstp\", \"settings\": {\"users\": [{\"username\": \"$SSTP_USERNAME\", \"password\": \"$SSTP_PASSWORD\"}], \"address\": [\"10.9.0.1/24\"]}, $(tls_server_settings)"
}
sstp_client() {
  echo "\"tag\": \"proxy\", \"protocol\": \"sstp\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $1, \"username\": \"$SSTP_USERNAME\", \"password\": \"$SSTP_PASSWORD\"}]}, $(tls_client_settings)"
}

ikev2_transport() {
  case "$1" in
    ikev2-udp-encap-*) echo udp_encapsulation ;;
    ikev2-tcp-*) echo tcp ;;
    *) echo udp ;;
  esac
}

ikev2_server() {
  local port="$1" transport="$2" nat="${MATRIX_IKEV2_NAT_PORT:?matrix IKEv2 NAT port is unset}"
  local settings="\"pre_shared_key\": \"$IKEV2_PSK\", \"local_id\": \"$IKEV2_SERVER_ID\", \"address\": [\"$IKEV2_ADDRESS\"], \"mtu\": 1380, \"nat_traversal_port\": $nat"
  if [[ "$transport" == tcp ]]; then
    settings+=", \"tcp_encapsulation\": true, \"tcp_port\": $port"
  fi
  echo "\"protocol\": \"ikev2-server\", \"settings\": {$settings}"
}

ikev2_client() {
  local id="$1" port="$2" nat="${MATRIX_IKEV2_NAT_PORT:?matrix IKEv2 NAT port is unset}"
  local transport settings
  transport="$(ikev2_transport "$id")"
  settings="\"server\": \"127.0.0.1\", \"pre_shared_key\": \"$IKEV2_PSK\", \"local_id\": \"$IKEV2_CLIENT_ID\", \"remote_id\": \"$IKEV2_SERVER_ID\", \"mtu\": 1380"
  case "$transport" in
    udp) settings+=", \"transport\": \"udp\", \"server_port\": $port, \"nat_traversal_port\": $nat" ;;
    udp_encapsulation) settings+=", \"transport\": \"udp_encapsulation\", \"server_port\": $nat" ;;
    tcp) settings+=", \"transport\": \"tcp\", \"server_port\": $port" ;;
  esac
  echo "\"tag\": \"proxy\", \"protocol\": \"ikev2\", \"settings\": {$settings}"
}

scenario_config() {
  local port="$2" cover="${3:-}" inner="${4:-}" shards="${5:-1}" ready="${6:-}" cover_json=""
  if [[ -n "$cover" ]]; then cover_json="$(cover_inbound "$cover")"; fi
  case "$1" in
    ikev2-*) server_config "$(ikev2_server "$port" "$(ikev2_transport "$1")")" "$(ikev2_client "$1" "$port")" "$port" ;;
    ssh-*) server_config "$(ssh_server)" "$(ssh_client "$port")" "$port" ;;
    shadowtls-*) shadowtls_server_config "$1" "$port" "$cover" "$inner" ;;
    anytls-tls-raw-*) server_config "$(anytls_server), $(tls_server_settings)" "$(anytls_client "$port"), $(tls_client_settings)" "$port" ;;
    snell-v6-raw-*) server_config "$(snell_server 6)" "$(snell_client 6 "$port")" "$port" ;;
    snell-obfs-http-raw-*) server_config "$(snell_server 5 http)" "$(snell_client 4 "$port" http)" "$port" ;;
    snell-raw-*) server_config "$(snell_server 5)" "$(snell_client 4 "$port")" "$port" ;;
    tuic-raw-*) server_config "$(tuic_server), $(tuic_tls_server_settings)" "$(tuic_client "$port"), $(tuic_tls_client_settings)" "$port" ;;
    juicity-raw-*) server_config "$(juicity_server), $(tuic_tls_server_settings)" "$(juicity_client "$port"), $(tuic_tls_client_settings)" "$port" ;;
    vless-raw-routed-*) routed_server_config "$(vless_server ', "streamSettings": {"network": "tcp"}')" "$(vless_client ', "streamSettings": {"network": "tcp"}' "$port")" "$port" ;;
    vless-raw-mux-*) protocol_scenario vless raw "$port" "$cover" mux ;;
    vmess-raw-mux-*) protocol_scenario vmess raw "$port" "$cover" mux ;;
    trojan-raw-mux-*) protocol_scenario trojan raw "$port" "$cover" mux ;;
    shadowsocks-raw-mux-*) protocol_scenario shadowsocks raw "$port" "$cover" mux ;;
    shadowsocks2022-raw-mux-*) protocol_scenario shadowsocks2022 raw "$port" "$cover" mux ;;
    vless-raw-*) server_config "$(vless_server ', "streamSettings": {"network": "tcp"}')" "$(vless_client ', "streamSettings": {"network": "tcp"}' "$port")" "$port" ;;
    vless-encryption-raw-*) server_config "$(vless_server_encryption ', "streamSettings": {"network": "tcp"}')" "$(vless_client_encryption ', "streamSettings": {"network": "tcp"}' "$port")" "$port" ;;
    vless-encryption-tls-raw-*) server_config "$(vless_server_encryption ", $(tls_server_settings)")" "$(vless_client_encryption ", $(tls_client_settings)" "$port")" "$port" ;;
    vless-encryption-reality-raw-*) server_config "$(vless_server_encryption ", $(reality_server_settings tcp "")")" "$(vless_client_encryption ", $(reality_client_settings tcp "")" "$port")" "$port" "$cover_json" ;;
    vless-tls-ws-ed-*) server_config "$(vless_server ", $(tls_ws_ed_server_settings)")" "$(vless_client ", $(tls_ws_ed_client_settings)" "$port")" "$port" ;;
    vless-ws-ed-*) server_config "$(vless_server ", $(ws_ed_settings)")" "$(vless_client ", $(ws_ed_settings)" "$port")" "$port" ;;
    vless-tls-httpupgrade-ed-*) server_config "$(vless_server ", $(tls_httpupgrade_ed_server_settings)")" "$(vless_client ", $(tls_httpupgrade_ed_client_settings)" "$port")" "$port" ;;
    vless-tls-httpupgrade-*) server_config "$(vless_server ", $(tls_httpupgrade_server_settings)")" "$(vless_client ", $(tls_httpupgrade_client_settings)" "$port")" "$port" ;;
    vless-httpupgrade-ed-*) server_config "$(vless_server ", $(httpupgrade_ed_settings)")" "$(vless_client ", $(httpupgrade_ed_settings)" "$port")" "$port" ;;
    vless-tls-grpc-multi-*) server_config "$(vless_server ", $(tls_grpc_multi_server_settings)")" "$(vless_client ", $(tls_grpc_multi_client_settings)" "$port")" "$port" ;;
    vless-grpc-multi-*) server_config "$(vless_server ", $(grpc_multi_settings)")" "$(vless_client ", $(grpc_multi_settings)" "$port")" "$port" ;;
    vless-tls-xhttp-h2-streamone-mux-*) server_config "$(vless_server ", $(tls_xhttp_server_settings stream-one h2)")" "$(vless_client ", $(tls_xhttp_client_settings stream-one h2 xmux)" "$port")" "$port" ;;
    vless-tls-xhttp-h2-*) server_config "$(vless_server ", $(tls_xhttp_server_settings auto h2)")" "$(vless_client ", $(tls_xhttp_client_settings auto h2)" "$port")" "$port" ;;
    vless-tls-xhttp-h3-*) server_config "$(vless_server ", $(tls_xhttp_server_settings auto h3)")" "$(vless_client ", $(tls_xhttp_client_settings auto h3)" "$port")" "$port" ;;
    vless-tls-xhttp-h1-*) server_config "$(vless_server ", $(tls_xhttp_server_settings auto http/1.1)")" "$(vless_client ", $(tls_xhttp_client_settings auto http/1.1)" "$port")" "$port" ;;
    vless-xhttp-streamup-*) server_config "$(vless_server ", $(xhttp_h1_settings stream-up)")" "$(vless_client ", $(xhttp_h1_settings stream-up)" "$port")" "$port" ;;
    vless-xhttp-streamone-*) server_config "$(vless_server ", $(xhttp_h1_settings stream-one)")" "$(vless_client ", $(xhttp_h1_settings stream-one)" "$port")" "$port" ;;
    vless-xhttp-packets-*) server_config "$(vless_server ", $(xhttp_h1_settings packet-up)")" "$(vless_client ", $(xhttp_h1_settings packet-up)" "$port")" "$port" ;;
    vless-tls-raw-*) server_config "$(vless_server ", $(tls_server_settings)")" "$(vless_client ", $(tls_client_settings)" "$port")" "$port" ;;
    vless-http-*) protocol_scenario vless http "$port" "$cover" ;;
    vless-tls-http-h3-*) protocol_scenario vless tls-http-h3 "$port" "$cover" ;;
    vless-tls-http-*) protocol_scenario vless tls-http "$port" "$cover" ;;
    vless-ws-*) server_config "$(vless_server ", $(stream_json ws)")" "$(vless_client ", $(stream_json ws)" "$port")" "$port" ;;
    vless-grpc-*) server_config "$(vless_server ", $(stream_json grpc)")" "$(vless_client ", $(stream_json grpc)" "$port")" "$port" ;;
    vless-xhttp-h2c-*) server_config "$(vless_server ", $(stream_json xhttp-h2c)")" "$(vless_client ", $(stream_json xhttp-h2c)" "$port")" "$port" ;;
    vless-xhttp-*) server_config "$(vless_server ", $(stream_json xhttp)")" "$(vless_client ", $(stream_json xhttp)" "$port")" "$port" ;;
    vmess-raw-*) server_config "\"protocol\": \"vmess\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}]}, \"streamSettings\": {\"network\": \"tcp\"}" "\"tag\": \"proxy\", \"protocol\": \"vmess\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"users\": [{\"id\": \"$UUID\", \"security\": \"auto\"}]}]}, \"streamSettings\": {\"network\": \"tcp\"}" "$port" ;;
    vmess-tls-raw-*) server_config "\"protocol\": \"vmess\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}]}, $(tls_server_settings)" "\"tag\": \"proxy\", \"protocol\": \"vmess\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"users\": [{\"id\": \"$UUID\", \"security\": \"auto\"}]}]}, $(tls_client_settings)" "$port" ;;
    trojan-raw-*) server_config "\"protocol\": \"trojan\", \"settings\": {\"clients\": [{\"password\": \"$PASSWORD\"}]}" "\"tag\": \"proxy\", \"protocol\": \"trojan\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"password\": \"$PASSWORD\"}]}" "$port" ;;
    trojan-tls-raw-*) server_config "\"protocol\": \"trojan\", \"settings\": {\"clients\": [{\"password\": \"$PASSWORD\"}]}, $(tls_server_settings)" "\"tag\": \"proxy\", \"protocol\": \"trojan\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"password\": \"$PASSWORD\"}]}, $(tls_client_settings)" "$port" ;;
    vless-tls-ws-*) server_config "$(vless_server ", $(tls_ws_server_settings)")" "$(vless_client ", $(tls_ws_client_settings)" "$port")" "$port" ;;
    shadowsocks-raw-*) server_config "\"protocol\": \"shadowsocks\", \"settings\": {\"method\": \"aes-256-gcm\", \"password\": \"$SS_PASSWORD\", \"network\": \"tcp,udp\"}" "\"tag\": \"proxy\", \"protocol\": \"shadowsocks\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"method\": \"aes-256-gcm\", \"password\": \"$SS_PASSWORD\"}]}" "$port" ;;
    shadowsocks2022-raw-*) server_config "\"protocol\": \"shadowsocks\", \"settings\": {\"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"$SS2022_PASSWORD\", \"network\": \"tcp,udp\"}" "\"tag\": \"proxy\", \"protocol\": \"shadowsocks\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"method\": \"2022-blake3-aes-128-gcm\", \"password\": \"$SS2022_PASSWORD\"}]}" "$port" ;;
    vless-httpupgrade-*) server_config "$(vless_server ", $(httpupgrade_settings)")" "$(vless_client ", $(httpupgrade_settings)" "$port")" "$port" ;;
    vless-tls-grpc-*) server_config "$(vless_server ", $(tls_grpc_server_settings)")" "$(vless_client ", $(tls_grpc_client_settings)" "$port")" "$port" ;;
    vless-reality-raw-*) server_config "$(vless_server ", $(reality_server_settings tcp "")")" "$(vless_client ", $(reality_client_settings tcp "")" "$port")" "$port" "$cover_json" ;;
    vless-reality-http-*) server_config "$(vless_server ", $(reality_server_settings http ', "httpSettings": {"path": "/tunnel", "host": ["carrier.test"], "method": "POST"}')")" "$(vless_client ", $(reality_client_settings http ', "httpSettings": {"path": "/tunnel", "host": ["carrier.test"], "method": "POST"}')" "$port")" "$port" "$cover_json" ;;
    vless-reality-grpc-*) server_config "$(vless_server ", $(reality_server_settings grpc ', "grpcSettings": {"serviceName": "TunnelService"}')")" "$(vless_client ", $(reality_client_settings grpc ', "grpcSettings": {"serviceName": "TunnelService"}')" "$port")" "$port" "$cover_json" ;;
    vless-reality-xhttp-*) server_config "$(vless_server ", $(reality_server_settings xhttp ', "xhttpSettings": {"path": "/share"}')")" "$(vless_client ", $(reality_client_settings xhttp ', "xhttpSettings": {"path": "/share"}')" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-edge-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" edge)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-ios-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" ios)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-android-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" android)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-random-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" random)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-randomized-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" randomized)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-firefox-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" firefox)" "$port")" "$port" "$cover_json" ;;
    vless-vision-reality-safari-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "" safari)" "$port")" "$port" "$cover_json" ;;
    vless-vision-tls-*) server_config "$(vless_server_vision ", $(tls_server_settings)")" "$(vless_client_vision ", $(tls_client_settings)" "$port")" "$port" ;;
    vless-vision-reality-*) server_config "$(vless_server_vision ", $(reality_server_settings tcp "")")" "$(vless_client_vision ", $(reality_client_settings tcp "")" "$port")" "$port" "$cover_json" ;;
    vless-quic-*) server_config "$(vless_server ", $(quic_server_settings)")" "$(vless_client ", $(quic_client_settings)" "$port")" "$port" ;;
    vless-kcp-*) server_config "$(vless_server ", $(kcp_settings)")" "$(vless_client ", $(kcp_settings)" "$port")" "$port" ;;
    vless-hysteria-*) server_config "$(vless_server ", $(hysteria_server_settings)")" "$(vless_client ", $(hysteria_client_settings)" "$port")" "$port" ;;
    hysteria-v1-*) server_config "$(hysteria_v1_server_settings)" "$(hysteria_v1_client_settings "$port")" "$port" ;;
    slipstream-*) server_config "$(slipstream_server "$ready")" "$(slipstream_client "$port")" "$port" ;;
    wireguard-kernel-raw-*) server_config "$(wireguard_server)" "$(wireguard_kernel_client "$port")" "$port" ;;
    wireguard-raw-*) server_config "$(wireguard_server)" "$(wireguard_client "$port")" "$port" ;;
    sstp-*) server_config "$(sstp_server)" "$(sstp_client "$port")" "$port" ;;
    openvpn-*)
      local dir="${MATRIX_OPENVPN_PKI:-}" sink="${MATRIX_OPENVPN_SINK:-10.8.0.1}"
      [[ -n "$dir" ]] || { echo "::error::the OpenVPN cell has no pki directory" >&2; return 1; }
      cat <<EOF
{"inbounds": [], "openvpn_server": {"port": $port, "pki": "$dir", "sink": "$sink"},
 "outbounds": [{"tag": "proxy", "protocol": "openvpn", "settings": {"server": "127.0.0.1", "server_port": $port, "network": "tcp",
   "tls": {"server_name": "server.test", "certificate_path": "$dir/ca.pem",
           "client_certificate_path": "$dir/client.pem", "client_key_path": "$dir/client.key"},
   "data_ciphers": ["AES-256-GCM"], "auth": "SHA256", "mtu": 1500}},
  {"tag": "direct", "protocol": "freedom", "settings": {}}],
 "routing": {"rules": [{"type": "field", "inboundTag": ["harness-socks"], "outboundTag": "proxy"},
                       {"type": "field", "inboundTag": ["matrix-server"], "outboundTag": "direct"}]}}
EOF
      ;;
    vmess-tls-ws-*) server_config "\"protocol\": \"vmess\", \"settings\": {\"clients\": [{\"id\": \"$UUID\"}]}, $(tls_ws_server_settings)" "\"tag\": \"proxy\", \"protocol\": \"vmess\", \"settings\": {\"vnext\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"users\": [{\"id\": \"$UUID\", \"security\": \"auto\"}]}]}, $(tls_ws_client_settings)" "$port" ;;
    trojan-tls-ws-*) server_config "\"protocol\": \"trojan\", \"settings\": {\"clients\": [{\"password\": \"$PASSWORD\"}]}, $(tls_ws_server_settings)" "\"tag\": \"proxy\", \"protocol\": \"trojan\", \"settings\": {\"servers\": [{\"address\": \"127.0.0.1\", \"port\": $port, \"password\": \"$PASSWORD\"}]}, $(tls_ws_client_settings)" "$port" ;;
    connect-udp-h1-*) server_config "$(connect_udp_server_settings h1)" "$(foxy_connect_udp_client_settings "$port" h1)" "$port" ;;
    connect-udp-h2-*) server_config "$(connect_udp_server_settings h2)" "$(foxy_connect_udp_client_settings "$port" h2)" "$port" ;;
    connect-udp-h3-*) server_config "$(connect_udp_server_settings h3)" "$(foxy_connect_udp_client_settings "$port" h3)" "$port" ;;
    masque-h1-*) server_config "$(masque_server_settings h1)" "$(masque_client_settings "$port" h1)" "$port" ;;
    masque-h2c-*) server_config "$(masque_server_settings h2c)" "$(masque_client_settings "$port" h2c)" "$port" ;;
    masque-h2-*) server_config "$(masque_server_settings h2)" "$(masque_client_settings "$port" h2)" "$port" ;;
    masque-*) server_config "$(masque_server_settings)" "$(masque_client_settings "$port")" "$port" ;;
    warp-masque-*) server_config "$(masque_server_settings)" "$(warp_client_settings "$port")" "$port" ;;
    warp-gool-classic-*)
      if (( shards > 1 )); then
        nested_classic_config_sharded "$shards" "$port" "$inner" "$(warp_classic_client_settings "$port" "$inner" ferrox "$shards")"
      else
        nested_server_config "$port" "$inner" "$(wireguard_classic_server)" "$(wireguard_inner_server)" "$(warp_classic_client_settings "$port" "$inner" ferrox 1)" "127.0.0.2"
      fi ;;
    warp-gool-*) nested_server_config_sharded "$shards" "$port" "$inner" "$(warp_gool_client_settings "$port" "$inner" ferrox "$shards")" ;;
    warp-mim-*) nested_server_config "$port" "$inner" "$(masque_server_settings)" "$(masque_inner_server_settings)" "$(warp_mim_client_settings "$port" "$inner")" "127.0.0.2" ;;
    socks-raw-*) server_config "$(socks_server)" "$(socks_client "$port")" "$port" ;;
    http-raw-*) server_config "$(http_server)" "$(http_client "$port")" "$port" ;;
    vmess-*) dispatch_protocol vmess "$1" "$port" "$cover" ;;
    trojan-*) dispatch_protocol trojan "$1" "$port" "$cover" ;;
    shadowsocks2022-*) dispatch_protocol shadowsocks2022 "$1" "$port" "$cover" ;;
    shadowsocks-*) dispatch_protocol shadowsocks "$1" "$port" "$cover" ;;
    *) echo "::error::unknown scenario $1" >&2; return 1 ;;
  esac
}

MIB=1024
KIb=$((1024 * MIB))
GIB=$((1024 * 1024))

# Every carrier a stream-based proxy protocol can ride in this tree. The grid is protocol by
# carrier, so a carrier added here is measured for VMess, Trojan and both Shadowsocks dialects
# without another list. QUIC is absent: xray-core has no transport at its pin and sing-box
# cannot serve these protocols, so a QUIC row would have no reference; the VLESS QUIC cell keeps
# its sing-box control. Shadowsocks is absent from the v2ray HTTP carriers: sing-box does not
# serve Shadowsocks over `v2rayhttp`, so those cells have no reference. Native v2ray HTTP/3 is
# ferrox-only: no pinned reference serves it, so those cells run as single-engine measurements.
# `full` dedupes against the older hand-written rows.
matrix_carriers() {
  printf '%s\n' \
    raw tls-raw ws tls-ws ws-ed tls-ws-ed \
    httpupgrade tls-httpupgrade httpupgrade-ed tls-httpupgrade-ed \
    http tls-http tls-http-h3 \
    grpc tls-grpc grpc-multi tls-grpc-multi \
    xhttp xhttp-h2c tls-xhttp-h1 tls-xhttp-h2 tls-xhttp-h3 xhttp-streamone xhttp-streamup xhttp-packets \
    kcp hysteria reality-raw
}

matrix_protocols() {
  printf '%s\n' vmess trojan shadowsocks shadowsocks2022
}

carrier_matrix() {
  local proto carrier
  for proto in $(matrix_protocols); do
    for carrier in $(matrix_carriers); do
      case "$proto:$carrier" in
        shadowsocks:http | shadowsocks:tls-http | shadowsocks:tls-http-h3 | shadowsocks2022:http | shadowsocks2022:tls-http | shadowsocks2022:tls-http-h3) continue ;;
      esac
      echo "$proto-$carrier-down-8 download 8 256 65536"
    done
  done
  for proto in $(matrix_protocols); do
    for carrier in raw tls-raw ws tls-ws grpc tls-grpc; do
      echo "$proto-$carrier-up-1 upload 1 2048 65536"
      echo "$proto-$carrier-duplex-8 full-duplex 8 128 65536"
    done
    echo "$proto-raw-udp-8 udp 8 64 1200 0"
    echo "$proto-raw-idle-100 held-open 100 1 1 10000"
    echo "$proto-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
  done
}

standard_scenarios() {
  echo "vless-raw-down-1 download 1 2048 65536"
  echo "vless-raw-down-8 download 8 256 65536"
  echo "vless-raw-up-1 upload 1 2048 65536"
  echo "vless-raw-duplex-8 full-duplex 8 128 65536"
  echo "vless-ws-down-8 download 8 256 65536"
  echo "vless-grpc-down-8 download 8 256 65536"
  echo "vless-xhttp-down-8 download 8 256 65536"
  echo "vless-http-down-8 download 8 256 65536"
  echo "vless-tls-http-down-8 download 8 256 65536"
  echo "vless-tls-http-h3-down-8 download 8 256 65536"
  echo "vless-reality-http-down-8 download 8 256 65536"
  echo "vmess-raw-down-8 download 8 256 65536"
  echo "trojan-raw-down-8 download 8 256 65536"
  echo "shadowsocks-raw-down-8 download 8 256 65536"
  echo "vless-raw-setup-1k download 1 1000 8"
  echo "vless-encryption-raw-down-8 download 8 256 65536"
  echo "vless-tls-raw-down-8 download 8 256 65536"
  echo "vless-encryption-tls-raw-down-8 download 8 256 65536"
  echo "vless-tls-raw-up-1 upload 1 2048 65536"
  echo "vless-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "vless-tls-ws-down-8 download 8 256 65536"
  echo "trojan-tls-raw-down-8 download 8 256 65536"
  echo "vless-httpupgrade-down-8 download 8 256 65536"
  echo "vless-tls-grpc-down-8 download 8 256 65536"
  echo "vless-reality-raw-down-8 download 8 256 65536"
  echo "vless-encryption-reality-raw-down-8 download 8 256 65536"
  echo "vless-reality-grpc-down-8 download 8 256 65536"
  echo "vless-reality-xhttp-down-8 download 8 256 65536"
  echo "vless-vision-tls-raw-down-8 download 8 256 65536"
  echo "vless-vision-reality-raw-down-8 download 8 256 65536"
  echo "vless-kcp-down-8 download 8 256 65536"
  echo "vless-quic-down-8 download 8 256 65536"
  echo "vless-hysteria-down-8 download 8 256 65536"
  echo "hysteria-v1-down-8 download 8 256 65536"
  echo "slipstream-raw-down-8 download 8 256 65536"
  echo "slipstream-raw-up-1 upload 1 2048 65536"
  echo "slipstream-raw-duplex-8 full-duplex 8 128 65536"
  echo "slipstream-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
  echo "slipstream-raw-idle-100 held-open 100 1 1 10000"
  echo "slipstream-raw-reconnect-16 reconnect 16 32 1 0"
  echo "anytls-tls-raw-down-8 download 8 256 65536"
  echo "anytls-tls-raw-up-1 upload 1 2048 65536"
  echo "anytls-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "anytls-tls-raw-udp-8 udp 8 64 1200 0"
  echo "anytls-tls-raw-mixed-8 mixed 8 16 1200 0"
  echo "snell-raw-down-8 download 8 256 65536"
  echo "snell-raw-up-1 upload 1 2048 65536"
  echo "snell-raw-duplex-8 full-duplex 8 128 65536"
  echo "snell-v6-raw-down-8 download 8 256 65536"
  echo "snell-obfs-http-raw-down-8 download 8 256 65536"
  echo "tuic-raw-down-8 download 8 256 65536"
  echo "tuic-raw-up-1 upload 1 2048 65536"
  echo "tuic-raw-duplex-8 full-duplex 8 128 65536"
  echo "tuic-raw-udp-8 udp 8 64 1200 0"
  echo "juicity-raw-down-8 download 8 256 65536"
  echo "juicity-raw-up-1 upload 1 2048 65536"
  echo "juicity-raw-duplex-8 full-duplex 8 128 65536"
  echo "juicity-raw-udp-8 udp 8 64 1200 0"
  echo "ssh-raw-down-1 download 1 2048 65536"
  echo "ssh-raw-down-8 download 8 256 65536"
  echo "ssh-raw-up-1 upload 1 2048 65536"
  echo "ssh-raw-duplex-8 full-duplex 8 128 65536"
  echo "shadowtls-tls-raw-down-1 download 1 2048 65536"
  echo "shadowtls-tls-raw-down-8 download 8 256 65536"
  echo "shadowtls-tls-raw-down-64 download 64 64 65536"
  echo "shadowtls-tls-raw-up-1 upload 1 2048 65536"
  echo "shadowtls-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "shadowtls-tls-raw-idle-100 held-open 100 1 1 10000"
  echo "shadowtls-tls-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
  echo "shadowtls-v1-tls-raw-down-1 download 1 2048 65536"
  echo "shadowtls-v1-tls-raw-down-8 download 8 256 65536"
  echo "shadowtls-v1-tls-raw-up-1 upload 1 2048 65536"
  echo "shadowtls-v1-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "shadowtls-v2-tls-raw-down-1 download 1 2048 65536"
  echo "shadowtls-v2-tls-raw-down-8 download 8 256 65536"
  echo "shadowtls-v2-tls-raw-up-1 upload 1 2048 65536"
  echo "shadowtls-v2-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "shadowtls-strict-tls-raw-down-8 download 8 256 65536"
  echo "shadowtls-sni-tls-raw-down-8 download 8 256 65536"
  echo "shadowtls-detour-tls-raw-down-8 download 8 256 65536"
  echo "wireguard-raw-down-8 download 8 256 65536"
  echo "wireguard-kernel-raw-down-8 download 8 256 65536"
  echo "openvpn-tcp-down-8 download 8 256 65536"
  echo "openvpn-tcp-up-1 upload 1 2048 65536"
  echo "openvpn-tcp-duplex-8 full-duplex 8 128 65536"
  echo "openvpn-tcp-latency-1 tcp-latency 1 1000 64 0"
  echo "sstp-tls-raw-down-8 download 8 256 65536"
  echo "sstp-tls-raw-up-1 upload 1 2048 65536"
  echo "sstp-tls-raw-duplex-8 full-duplex 8 128 65536"
  echo "sstp-tls-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
  echo "ikev2-udp-down-8 download 8 256 65536"
  echo "ikev2-udp-encap-down-8 download 8 256 65536"
  echo "ikev2-tcp-down-8 download 8 256 65536"
  echo "shadowsocks2022-raw-down-8 download 8 256 65536"
  echo "vmess-tls-ws-down-8 download 8 256 65536"
  echo "trojan-tls-ws-down-8 download 8 256 65536"
  echo "masque-down-8 download 8 256 65536"
  echo "masque-h1-down-8 download 8 256 65536"
  echo "masque-h2-down-8 download 8 256 65536"
  echo "masque-h2c-down-8 download 8 256 65536"
  echo "connect-udp-h1-udp-8 udp 8 64 1200 0"
  echo "connect-udp-h2-udp-8 udp 8 64 1200 0"
  echo "connect-udp-h3-udp-8 udp 8 64 1200 0"
  echo "warp-masque-down-8 download 8 256 65536"
  echo "warp-gool-down-8 download 8 256 65536"
  echo "warp-gool-classic-down-8 download 8 256 65536"
  echo "warp-mim-down-8 download 8 256 65536"
  echo "vless-ws-ed-down-8 download 8 256 65536"
  echo "vless-tls-ws-ed-down-8 download 8 256 65536"
  echo "vless-httpupgrade-ed-down-8 download 8 256 65536"
  echo "vless-tls-httpupgrade-down-8 download 8 256 65536"
  echo "vless-tls-httpupgrade-ed-down-8 download 8 256 65536"
  echo "vless-grpc-multi-down-8 download 8 256 65536"
  echo "vless-tls-grpc-multi-down-8 download 8 256 65536"
  echo "vless-tls-xhttp-h1-down-8 download 8 256 65536"
  echo "vless-tls-xhttp-h2-down-8 download 8 256 65536"
  echo "vless-tls-xhttp-h3-down-8 download 8 256 65536"
  echo "vless-xhttp-h2c-down-8 download 8 256 65536"
  echo "vless-xhttp-streamone-down-8 download 8 256 65536"
  echo "vless-xhttp-streamup-down-8 download 8 256 65536"
  echo "vless-xhttp-packets-down-8 download 8 256 65536"
  echo "vless-grpc-bulk-down-1 download 1 2048 65536"
  echo "vless-vision-reality-bulk-down-1 download 1 2048 65536"
  echo "vless-vision-reality-firefox-down-8 download 8 256 65536"
  echo "vless-vision-reality-safari-down-8 download 8 256 65536"
  echo "vless-vision-reality-edge-down-8 download 8 256 65536"
  echo "vless-vision-reality-ios-down-8 download 8 256 65536"
  echo "vless-vision-reality-android-down-8 download 8 256 65536"
  echo "vless-vision-reality-random-down-8 download 8 256 65536"
  echo "vless-vision-reality-randomized-down-8 download 8 256 65536"
  echo "vless-raw-routed-down-8 download 8 256 65536"
  echo "vless-raw-idle idle 1 1 1 10000"
  echo "vless-raw-idle-100 held-open 100 1 1 10000"
  echo "vless-raw-idle-1000 held-open 1000 1 1 10000"
  echo "vless-raw-reconnect-16 reconnect 16 32 1 0"
  echo "vless-raw-udp-8 udp 8 64 1200 0"
  echo "vless-raw-mixed-8 mixed 8 16 1200 0"
  echo "vless-vision-reality-udp-8 udp 8 64 1200 0"
  echo "vless-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
  echo "vmess-grpc-down-8 download 8 256 65536"
  echo "vmess-tls-grpc-down-8 download 8 256 65536"
  echo "vmess-httpupgrade-down-8 download 8 256 65536"
  echo "vmess-tls-httpupgrade-down-8 download 8 256 65536"
  echo "vmess-xhttp-down-8 download 8 256 65536"
  echo "vmess-tls-xhttp-h2-down-8 download 8 256 65536"
  echo "vmess-tls-xhttp-h3-down-8 download 8 256 65536"
  echo "vmess-reality-raw-down-8 download 8 256 65536"
  echo "trojan-grpc-down-8 download 8 256 65536"
  echo "trojan-tls-grpc-down-8 download 8 256 65536"
  echo "trojan-httpupgrade-down-8 download 8 256 65536"
  echo "trojan-tls-xhttp-h2-down-8 download 8 256 65536"
  echo "trojan-tls-xhttp-h3-down-8 download 8 256 65536"
  echo "trojan-reality-raw-down-8 download 8 256 65536"
  echo "shadowsocks-tls-raw-down-8 download 8 256 65536"
  echo "shadowsocks-ws-down-8 download 8 256 65536"
  echo "shadowsocks-grpc-down-8 download 8 256 65536"
  echo "shadowsocks2022-tls-raw-down-8 download 8 256 65536"
  echo "shadowsocks2022-ws-down-8 download 8 256 65536"
  # Carriers every protocol already serves but the standard tier did not measure: KCP and
  # Hysteria for all four families, QUIC for Trojan, TLS-raw for VMess, and HTTPUpgrade for
  # both Shadowsocks dialects. The plain ws cells flap on the server leg, so they wait.
  echo "vmess-tls-raw-down-8 download 8 256 65536"
  echo "vmess-kcp-down-8 download 8 256 65536"
  echo "trojan-tls-httpupgrade-down-8 download 8 256 65536"
  echo "trojan-kcp-down-8 download 8 256 65536"
  echo "trojan-quic-down-8 download 8 256 65536"
  echo "trojan-hysteria-down-8 download 8 256 65536"
  echo "shadowsocks-httpupgrade-down-8 download 8 256 65536"
  echo "shadowsocks-kcp-down-8 download 8 256 65536"
  echo "shadowsocks2022-httpupgrade-down-8 download 8 256 65536"
  echo "shadowsocks2022-kcp-down-8 download 8 256 65536"
  echo "socks-raw-down-8 download 8 256 65536"
  echo "http-raw-down-8 download 8 256 65536"
  # Mux.Cool is a client-side carrier above every protocol, so one raw lane per
  # family prices the shared session; the up/duplex/udp lanes show the same pool
  # carrying each direction. `xmux` is the separate xHTTP stream-one H2 pool.
  echo "vless-raw-mux-down-8 download 8 256 65536"
  echo "vless-raw-mux-up-1 upload 1 2048 65536"
  echo "vless-raw-mux-duplex-8 full-duplex 8 128 65536"
  echo "vless-raw-mux-udp-8 udp 8 64 1200 0"
  echo "vless-raw-mux-mixed-8 mixed 8 16 1200 0"
  echo "vmess-raw-mux-down-8 download 8 256 65536"
  echo "trojan-raw-mux-down-8 download 8 256 65536"
  echo "shadowsocks-raw-mux-down-8 download 8 256 65536"
  echo "shadowsocks2022-raw-mux-down-8 download 8 256 65536"
  echo "vless-tls-xhttp-h2-streamone-mux-down-8 download 8 256 65536"
  echo "vmess-quic-down-8 download 8 256 65536"
}

scenarios() {
  {
  case "${1:-$tier}" in
    smoke) echo "vless-raw-down-1 download 1 2048 65536" ;;
    standard) standard_scenarios ;;
    full)
      standard_scenarios
      echo "vless-raw-down-16 download 16 128 65536"
      echo "shadowtls-v1-tls-raw-down-16 download 16 128 65536"
      echo "shadowtls-v1-tls-raw-down-64 download 64 64 65536"
      echo "shadowtls-v1-tls-raw-up-1 upload 1 2048 65536"
      echo "shadowtls-v1-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowtls-v1-tls-raw-idle-100 held-open 100 1 1 10000"
      echo "shadowtls-v1-tls-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
      echo "shadowtls-v2-tls-raw-down-16 download 16 128 65536"
      echo "shadowtls-v2-tls-raw-down-64 download 64 64 65536"
      echo "shadowtls-v2-tls-raw-up-1 upload 1 2048 65536"
      echo "shadowtls-v2-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowtls-v2-tls-raw-idle-100 held-open 100 1 1 10000"
      echo "shadowtls-v2-tls-raw-tcp-latency-1 tcp-latency 1 1000 64 0"
      echo "shadowtls-tls-raw-down-16 download 16 128 65536"
      echo "shadowtls-strict-tls-raw-up-1 upload 1 2048 65536"
      echo "shadowtls-strict-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowtls-sni-tls-raw-up-1 upload 1 2048 65536"
      echo "shadowtls-sni-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowtls-detour-tls-raw-up-1 upload 1 2048 65536"
      echo "shadowtls-detour-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "vless-ws-down-16 download 16 128 65536"
      echo "vless-raw-duplex-16 full-duplex 16 64 65536"
      echo "vless-tls-raw-duplex-16 full-duplex 16 64 65536"
      echo "vless-raw-down-64 download 64 64 65536"
      echo "vless-tls-raw-down-64 download 64 64 65536"
      echo "vless-raw-duplex-64 full-duplex 64 64 65536"
      echo "vmess-raw-down-64 download 64 64 65536"
      echo "trojan-raw-down-64 download 64 64 65536"
      echo "vmess-raw-up-1 upload 1 2048 65536"
      echo "vmess-raw-duplex-8 full-duplex 8 128 65536"
      echo "trojan-raw-up-1 upload 1 2048 65536"
      echo "trojan-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowsocks-raw-up-1 upload 1 2048 65536"
      echo "shadowsocks-raw-duplex-8 full-duplex 8 128 65536"
      echo "shadowsocks2022-raw-up-1 upload 1 2048 65536"
      echo "shadowsocks2022-raw-duplex-8 full-duplex 8 128 65536"
      echo "vless-httpupgrade-up-1 upload 1 2048 65536"
      echo "vless-httpupgrade-duplex-8 full-duplex 8 128 65536"
      echo "vless-http-up-1 upload 1 2048 65536"
      echo "vless-http-duplex-8 full-duplex 8 128 65536"
      echo "vless-tls-http-up-1 upload 1 2048 65536"
      echo "vless-tls-http-duplex-8 full-duplex 8 128 65536"
      echo "vless-tls-http-h3-up-1 upload 1 2048 65536"
      echo "vless-tls-http-h3-duplex-8 full-duplex 8 128 65536"
      echo "vless-grpc-up-1 upload 1 2048 65536"
      echo "vless-grpc-duplex-8 full-duplex 8 128 65536"
      echo "vless-xhttp-up-1 upload 1 2048 65536"
      echo "vless-xhttp-duplex-8 full-duplex 8 128 65536"
      echo "vless-kcp-up-1 upload 1 2048 65536"
      echo "vless-kcp-duplex-8 full-duplex 8 128 65536"
      echo "vless-quic-up-1 upload 1 2048 65536"
      echo "vless-quic-duplex-8 full-duplex 8 128 65536"
      echo "vless-hysteria-up-1 upload 1 2048 65536"
      echo "vless-hysteria-duplex-8 full-duplex 8 128 65536"
      echo "hysteria-v1-up-1 upload 1 2048 65536"
      echo "hysteria-v1-duplex-8 full-duplex 8 128 65536"
      echo "wireguard-raw-up-1 upload 1 2048 65536"
      echo "wireguard-raw-duplex-8 full-duplex 8 128 65536"
      echo "warp-masque-up-1 upload 1 2048 65536"
      echo "warp-masque-duplex-8 full-duplex 8 128 65536"
      echo "warp-masque-down-16 download 16 128 65536"
      echo "warp-masque-down-64 download 64 64 65536"
      echo "warp-masque-duplex-64 full-duplex 64 64 65536"
      echo "warp-gool-up-1 upload 1 2048 65536"
      echo "warp-gool-duplex-8 full-duplex 8 128 65536"
      echo "warp-gool-down-16 download 16 128 65536"
      echo "warp-gool-down-64 download 64 64 65536"
      echo "warp-gool-duplex-64 full-duplex 64 64 65536"
      echo "warp-gool-classic-up-1 upload 1 2048 65536"
      echo "warp-gool-classic-duplex-8 full-duplex 8 128 65536"
      echo "warp-gool-classic-down-16 download 16 128 65536"
      echo "warp-gool-classic-down-64 download 64 64 65536"
      echo "warp-gool-classic-duplex-64 full-duplex 64 64 65536"
      echo "warp-mim-up-1 upload 1 2048 65536"
      echo "warp-mim-duplex-8 full-duplex 8 128 65536"
      echo "warp-mim-down-16 download 16 128 65536"
      echo "warp-mim-down-64 download 64 64 65536"
      echo "warp-mim-duplex-64 full-duplex 64 64 65536"
      echo "wireguard-kernel-raw-up-1 upload 1 2048 65536"
      echo "wireguard-kernel-raw-duplex-8 full-duplex 8 128 65536"
      echo "ikev2-udp-up-1 upload 1 2048 65536"
      echo "ikev2-udp-duplex-8 full-duplex 8 128 65536"
      echo "ikev2-udp-udp-8 udp 8 64 1200 0"
      echo "ikev2-udp-tcp-latency-1 tcp-latency 1 1000 64 0"
      echo "ikev2-udp-encap-up-1 upload 1 2048 65536"
      echo "ikev2-udp-encap-duplex-8 full-duplex 8 128 65536"
      echo "ikev2-udp-encap-udp-8 udp 8 64 1200 0"
      echo "ikev2-udp-encap-tcp-latency-1 tcp-latency 1 1000 64 0"
      echo "ikev2-tcp-up-1 upload 1 2048 65536"
      echo "ikev2-tcp-duplex-8 full-duplex 8 128 65536"
      echo "ikev2-tcp-udp-8 udp 8 64 1200 0"
      echo "ikev2-tcp-tcp-latency-1 tcp-latency 1 1000 64 0"
      echo "vless-reality-raw-up-1 upload 1 2048 65536"
      echo "vless-reality-raw-duplex-8 full-duplex 8 128 65536"
      echo "vless-vision-tls-raw-up-1 upload 1 2048 65536"
      echo "vless-vision-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "vless-tls-grpc-up-1 upload 1 2048 65536"
      echo "vless-tls-grpc-duplex-8 full-duplex 8 128 65536"
      echo "vless-tls-ws-up-1 upload 1 2048 65536"
      echo "vless-tls-ws-duplex-8 full-duplex 8 128 65536"
      echo "vmess-tls-ws-up-1 upload 1 2048 65536"
      echo "vmess-tls-ws-duplex-8 full-duplex 8 128 65536"
      echo "vmess-tls-raw-down-8 download 8 256 65536"
      echo "vmess-tls-raw-up-1 upload 1 2048 65536"
      echo "vmess-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "trojan-tls-raw-up-1 upload 1 2048 65536"
      echo "trojan-tls-raw-duplex-8 full-duplex 8 128 65536"
      echo "trojan-tls-ws-up-1 upload 1 2048 65536"
      echo "trojan-tls-ws-duplex-8 full-duplex 8 128 65536"
      echo "vmess-raw-mux-up-1 upload 1 2048 65536"
      echo "vmess-raw-mux-duplex-8 full-duplex 8 128 65536"
      echo "vmess-raw-mux-udp-8 udp 8 64 1200 0"
      echo "trojan-raw-mux-up-1 upload 1 2048 65536"
      echo "trojan-raw-mux-duplex-8 full-duplex 8 128 65536"
      echo "trojan-raw-mux-udp-8 udp 8 64 1200 0"
      echo "shadowsocks-raw-mux-up-1 upload 1 2048 65536"
      echo "shadowsocks-raw-mux-duplex-8 full-duplex 8 128 65536"
      echo "shadowsocks-raw-mux-udp-8 udp 8 64 1200 0"
      echo "shadowsocks2022-raw-mux-up-1 upload 1 2048 65536"
      echo "shadowsocks2022-raw-mux-duplex-8 full-duplex 8 128 65536"
      echo "shadowsocks2022-raw-mux-udp-8 udp 8 64 1200 0"
      echo "vless-tls-xhttp-h2-streamone-mux-up-1 upload 1 2048 65536"
      echo "vless-tls-xhttp-h2-streamone-mux-duplex-8 full-duplex 8 128 65536"
      echo "vmess-quic-up-1 upload 1 2048 65536"
      echo "vmess-quic-duplex-8 full-duplex 8 128 65536"
      echo "trojan-quic-up-1 upload 1 2048 65536"
      echo "trojan-quic-duplex-8 full-duplex 8 128 65536"
      carrier_matrix
      ;;
  esac
  } | awk '!seen[$1]++' | matrix_scenario_variants
}
