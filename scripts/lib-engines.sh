#!/usr/bin/env bash

note() { echo "note: $*" >&2; }
fail() { echo "::error::$*" >&2; exit 1; }

: "${engine_build_dir:=$PWD/.parity-build}"
case "$engine_build_dir" in /*) ;; *) engine_build_dir="$PWD/$engine_build_dir" ;; esac

release_of() {
  awk -v want="$1" '
    /^\[sources\./ { in_source = ($0 == "[sources." want "]") }
    in_source && /^bench_release[[:space:]]*=/ {
      gsub(/^bench_release[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
      print; exit
    }
  ' "$pins_file"
}

release_digest_of() {
  awk -v want="$1" -v asset="$2" '
    /^\[sources\./ { in_source = ($0 == "[sources." want "]") }
    in_source && /^bench_sha256[[:space:]]*=/ {
      line = $0
      sub(/^[^=]*=[[:space:]]*"/, "", line)
      sub(/"[[:space:]]*$/, "", line)
      count = split(line, entries, ",")
      for (i = 1; i <= count; i++) {
        split(entries[i], pair, "=")
        name = pair[1]; value = pair[2]
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", name)
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
        if (name == asset) { print value; exit }
      }
    }
  ' "$pins_file"
}

pin_of() {
  awk -v want="$1" '
    /^\[sources\./ { in_source = ($0 == "[sources." want "]") }
    in_source && /^rev[[:space:]]*=/ {
      gsub(/^rev[[:space:]]*=[[:space:]]*"|"[[:space:]]*$/, "")
      print; exit
    }
  ' "$pins_file"
}

verify_checkout() {
  local name="$1" rev
  rev="$(pin_of "$name")"
  [[ -n "$rev" ]] || fail "no rev for $name in $pins_file"
  # Never let git walk up to the ferrox tree itself: a missing .git must read
  # as missing, not as the parent checkout's HEAD.
  if [[ ! -d "upstream/$name/.git" ]]; then
    fail "upstream/$name is missing; run scripts/fetch-upstream.sh"
  fi
  local have
  have="$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_COMMON_DIR -u GIT_INDEX_FILE \
    GIT_CEILING_DIRECTORIES="$PWD" git -C "upstream/$name" rev-parse HEAD 2>/dev/null)" || \
    fail "upstream/$name has no readable HEAD; re-run scripts/fetch-upstream.sh"
  [[ "$have" == "$rev" ]] || fail "upstream/$name is at $have, not the pinned $rev"
}

exe_suffix() {
  case "${OS:-}" in
    Windows_NT) printf '.exe' ;;
    *) printf '' ;;
  esac
}

shar_core_lib_name() {
  case "$(uname -s)" in
    Darwin) printf 'libsharcore.dylib' ;;
    MINGW* | MSYS* | CYGWIN* | Windows_NT) printf 'sharcore.dll' ;;
    *) printf 'libsharcore.so' ;;
  esac
}

engine_platform_supported() {
  case "$1" in
    ours | openvpn | openvpn3 | corevpn) [[ "$(uname -s)" == Linux ]] ;;
    aerion | shar-core | slipstream-rust | slipstream-anonvector) case "$(uname -s)" in Linux | Darwin) return 0 ;; *) return 1 ;; esac ;;
    mihomo | concord) case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) return 1 ;; *) return 0 ;; esac ;;
    *) return 0 ;;
  esac
}

built() {
  # `download-artifact` records the mode in its zip and restores 0644, so a
  # binary handed over from the build job arrives non-executable and would be
  # refused for the one thing `--no-build` needs it for. Put the bit back
  # before judging, or the cells job fails on a binary it was given.
  local path
  for path in "$1$(exe_suffix)" "$1"; do
    if [[ -f "$path" ]]; then
      chmod +x "$path" 2>/dev/null || true
    fi
    if [[ -f "$path" && -x "$path" ]]; then
      printf '%s\n' "$path"
      return 0
    fi
  done
  return 1
}

build() {
  local name="$1" rev binary cached
  # The reference trees are not held to this tree's lint gate: their vendored
  # dependencies trip `-D warnings` in ways their own maintainers accept.
  rev="$(pin_of "$name")"
  binary="$engine_dir/$name$(exe_suffix)"
  if cached="$(built "$binary")" &&
    { [[ "$name" != aether ]] || built "$engine_dir/aether-bin" >/dev/null; } &&
    { [[ "$name" != ours ]] || built "$engine_dir/ours-bin" >/dev/null; } &&
    { [[ "$name" != aerion ]] || built "$engine_dir/aerion-bin" >/dev/null; } &&
    { [[ "$name" != clash-rs ]] || built "$engine_dir/clash-rs-bin" >/dev/null; } &&
    { [[ "$name" != corduit ]] || built "$engine_dir/corduit-bin" >/dev/null; } &&
    { [[ "$name" != mihomo ]] || built "$engine_dir/mihomo-bin" >/dev/null; } &&
    { [[ "$name" != concord ]] || built "$engine_dir/concord-bin" >/dev/null; } &&
    { [[ "$name" != shar-core ]] || built "$engine_dir/$(shar_core_lib_name)" >/dev/null; } &&
    { [[ "$name" != slipstream-rust && "$name" != slipstream-anonvector ]] || built "$engine_dir/$name-bin" >/dev/null; } &&
    { [[ "$name" != openvpn ]] || built "$engine_dir/openvpn-bin" >/dev/null; } &&
    { [[ "$name" != openvpn3 ]] || built "$engine_dir/openvpn3-bin" >/dev/null; } &&
    { [[ "$name" != juicity ]] || { built "$engine_dir/juicity-client-bin" >/dev/null && built "$engine_dir/juicity-server-bin" >/dev/null; }; } &&
    { [[ "$name" != v2raya ]] || built "$engine_dir/v2raya-bin" >/dev/null; } &&
    { [[ "$name" != corevpn ]] || { built "$engine_dir/corevpn-bin" >/dev/null && built "$engine_dir/corevpn-server-bin" >/dev/null; }; }; then
    if [[ "$(cat "$binary.rev" 2>/dev/null)" == "$rev" ]]; then
      # A cache hit carries another lane's adapter beside its runtime: the one
      # script this tree edits is copied over it, or the cell runs the stale one.
      [[ "$name" != aether ]] || cp scripts/run-aether.py "$binary" || return 1
      [[ "$name" != clash-rs ]] || cp scripts/run-clash.py "$binary" || return 1
      [[ "$name" != corduit ]] || cp scripts/run-corduit.py "$binary" || return 1
      [[ "$name" != mihomo ]] || cp scripts/run-clash.py "$binary" || return 1
      [[ "$name" != concord ]] || cp scripts/run-clash.py "$binary" || return 1
      [[ "$name" != ours ]] || cp scripts/run-ours.py "$binary" || return 1
      [[ "$name" != aerion ]] || cp scripts/run-aerion.py "$binary" || return 1
      [[ "$name" != shar-core ]] || cp scripts/run-shar-core.py "$binary" || return 1
      [[ "$name" != slipstream-rust && "$name" != slipstream-anonvector ]] || cp scripts/run-slipstream-rust.py "$binary" || return 1
      [[ "$name" != openvpn && "$name" != openvpn3 && "$name" != corevpn ]] || cp scripts/run-openvpn.py "$binary" || return 1
      [[ "$name" != juicity ]] || cp scripts/run-juicity.py "$binary" || return 1
      [[ "$name" != v2raya ]] || cp scripts/run-v2raya.py "$binary" || return 1
      echo "$cached"
      return 0
    fi
    note "$name at $binary was not built from $rev; rebuilding"
    rm -f "$binary" "$binary.rev"
  fi
  # The artifact lane hands checkouts between jobs, and a checkout that did
  # not survive the handoff is re-fetched at its pin here, never guessed: the
  # subshell keeps verify_checkout's exit from ending the whole matrix run.
  if ! (verify_checkout "$name" 2>/dev/null); then
    note "re-fetching $name at its pin; the handoff did not carry it"
    local -a refetch=(--only "$name")
    [[ -z "${FERROX_UPSTREAM_HANDOFF:-}" ]] || refetch+=(--replace)
    ./scripts/fetch-upstream.sh "${refetch[@]}" >&2 || return 1
    verify_checkout "$name" || return 1
  fi
  case "$name" in
    xray-core)
      note "building the pinned Xray-core at $rev"
      (cd "upstream/$name" && GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -o "$OLDPWD/$binary" ./main) || return 1
      ;;
    sing-box)
      note "building the pinned sing-box at $rev"
      (cd "upstream/$name" && python3 "$OLDPWD/scripts/patch-sing-box.py" . &&
        GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -tags "with_utls,with_quic,with_wireguard,with_sstp,with_openvpn,with_openconnect" -o "$OLDPWD/$binary" ./cmd/sing-box) || return 1
      ;;
    juicity)
      note "building the pinned Juicity at $rev"
      (cd "upstream/$name" && GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -o "$OLDPWD/$engine_dir/juicity-client-bin$(exe_suffix)" ./cmd/client &&
        GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -o "$OLDPWD/$engine_dir/juicity-server-bin$(exe_suffix)" ./cmd/server) || return 1
      cp scripts/run-juicity.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    v2raya)
      note "building the pinned v2rayA core at $rev"
      (cd "upstream/$name/core" && GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -o "$OLDPWD/$engine_dir/v2raya-bin$(exe_suffix)" ./main) || return 1
      cp scripts/run-v2raya.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    zray-core)
      note "building the pinned Zray-Core at $rev"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/zray-core-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo build --release --locked -p zray-cli --bin zray) || return 1
      local zray_bin
      zray_bin="$(built "$engine_build_dir/zray-core-target/release/zray")" || return 1
      cp "$zray_bin" "$binary" || return 1
      ;;
    xray-rs)
      note "building the pinned xray-rs at $rev"
      (cd "upstream/$name" && python3 "$OLDPWD/scripts/patch-xray-rs.py" . &&
        CARGO_TARGET_DIR="$engine_build_dir/xray-rs-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo build --release --locked --bin xray) || return 1
      local xray_rs_bin
      xray_rs_bin="$(built "$engine_build_dir/xray-rs-target/release/xray")" || return 1
      cp "$xray_rs_bin" "$binary" || return 1
      ;;
    rxray)
      note "building the pinned rxray at $rev"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/rxray-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo build --release --locked --bin rxray) || return 1
      local rxray_bin
      rxray_bin="$(built "$engine_build_dir/rxray-target/release/rxray")" || return 1
      cp "$rxray_bin" "$binary" || return 1
      ;;
    xray-rust)
      note "building the pinned xray-rust at $rev (long: aws-lc-rs, quinn, prost)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/xray-rust-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo build --release -p xray-cli --bin xray-rust) || return 1
      local rust_cli
      rust_cli="$(built "$engine_build_dir/xray-rust-target/release/xray-rust")" || return 1
      cp "$rust_cli" "$binary" || return 1
      ;;
    xray-core-rust)
      # btls builds a patched BoringSSL with CMake, clang and a setup script; the
      # project publishes that build for the runners this matrix has, so use it
      # and keep the source checkout for reading rather than rebuilding it.
      local release asset
      release="$(release_of "$name")"
      [[ -n "$release" ]] || { note "no bench_release pinned for $name"; return 1; }
      case "$(uname -s)/$(uname -m)" in
        Linux/x86_64) asset="xray-linux-amd64" ;;
        Darwin/arm64 | Darwin/aarch64) asset="xray-macos-arm64" ;;
        Darwin/x86_64) asset="xray-macos-amd64" ;;
        MINGW*/x86_64 | MSYS*/x86_64 | CYGWIN*/x86_64) asset="xray-windows-amd64.exe" ;;
        *)
          note "no pinned xray-core-rust release for $(uname -s)/$(uname -m)"
          return 1
          ;;
      esac
      local digest part actual
      digest="$(release_digest_of "$name" "$asset")"
      [[ -n "$digest" ]] || { note "no pinned digest for $name $asset"; return 1; }
      note "downloading xray-core-rust $release ($asset)"
      part="$(mktemp "$binary.part.XXXXXX")" || return 1
      curl -fsSL --retry 3 --connect-timeout 20 --max-time 600 -o "$part" \
        "https://github.com/Be90nia/xray-core-rust/releases/download/$release/$asset" || {
        rm -f "$part"
        return 1
      }
      actual="$(python3 -c 'import hashlib,sys
print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$part")" || {
        rm -f "$part"
        return 1
      }
      if [[ "$actual" != "$digest" ]]; then
        rm -f "$part"
        note "$asset digest $actual does not match the pinned $digest"
        return 1
      fi
      mv -f "$part" "$binary" || return 1
      chmod +x "$binary" 2>/dev/null || true
      ;;
    aether)
      case "$(uname -s)" in
        Linux | Darwin) ;;
        *)
          note "aether's benchmark adapter is POSIX-only"
          return 1
          ;;
      esac
      note "building the pinned Aether at $rev (long: BoringSSL, quiche)"
      (cd "upstream/$name/aether" && CARGO_TARGET_DIR="$engine_build_dir/aether-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS cargo build --release --locked --bin aether) || return 1
      local aether_bin
      aether_bin="$(built "$engine_build_dir/aether-target/release/aether")" || return 1
      cp "$aether_bin" "$engine_dir/aether-bin" || return 1
      cp scripts/run-aether.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    clash-rs)
      note "building the pinned clash-rs at $rev (long: aws-lc-rs, protobuf)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/clash-rs-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked -p clash-rs) || return 1
      local clash_bin
      clash_bin="$(built "$engine_build_dir/clash-rs-target/release/clash-rs")" || return 1
      cp "$clash_bin" "$engine_dir/clash-rs-bin" || return 1
      cp scripts/run-clash.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    corduit)
      note "building the pinned Corduit replay example at $rev"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/corduit-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked --example engine_config_repro --features reality) || return 1
      local corduit_bin
      corduit_bin="$(built "$engine_build_dir/corduit-target/release/examples/engine_config_repro")" || return 1
      cp "$corduit_bin" "$engine_dir/corduit-bin" || return 1
      cp scripts/run-corduit.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    mihomo)
      note "building the pinned Mihomo at $rev"
      (cd "upstream/$name" && GOENV=off GOWORK=off CGO_ENABLED=0 \
        go build -trimpath -o "$OLDPWD/$engine_dir/mihomo-bin$(exe_suffix)" .) || return 1
      cp scripts/run-clash.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    concord)
      engine_platform_supported concord || {
        note "the shared Clash adapter is POSIX-only"
        return 1
      }
      note "building the pinned Concord at $rev (long: aws-lc-rs, quiche)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/concord-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked -p concord-desktop --bin concord) || return 1
      local concord_bin
      concord_bin="$(built "$engine_build_dir/concord-target/release/concord")" || return 1
      cp "$concord_bin" "$engine_dir/concord-bin" || return 1
      cp scripts/run-clash.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    ours)
      engine_platform_supported ours || {
        note "ours is a Linux proxy platform"
        return 1
      }
      note "building the pinned ours at $rev (long: many workspace crates)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/ours-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked -p ours --bin ours) || return 1
      local ours_bin
      ours_bin="$(built "$engine_build_dir/ours-target/release/ours")" || return 1
      cp "$ours_bin" "$engine_dir/ours-bin" || return 1
      cp scripts/run-ours.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    aerion)
      engine_platform_supported aerion || {
        note "aerion's benchmark adapter is POSIX-only"
        return 1
      }
      note "building the pinned Aerion at $rev (long: BoringSSL)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/aerion-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked --bin aerion) || return 1
      local aerion_bin
      aerion_bin="$(built "$engine_build_dir/aerion-target/release/aerion")" || return 1
      cp "$aerion_bin" "$engine_dir/aerion-bin" || return 1
      cp scripts/run-aerion.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    slipstream-rust | slipstream-anonvector)
      engine_platform_supported "$name" || {
        note "$name is POSIX-only"
        return 1
      }
      note "building the pinned $name at $rev (long: picoquic, openssl)"
      (cd "upstream/$name" && git submodule update --init --recursive >&2 &&
        CARGO_TARGET_DIR="$engine_build_dir/$name-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked -p slipstream-client --bin slipstream-client \
          --features openssl-vendored,picoquic-minimal-build) || return 1
      local slipstream_bin
      slipstream_bin="$(built "$engine_build_dir/$name-target/release/slipstream-client")" || return 1
      cp "$slipstream_bin" "$engine_dir/$name-bin" || return 1
      cp scripts/run-slipstream-rust.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    shar-core)
      engine_platform_supported shar-core || {
        note "shar-core's benchmark adapter is POSIX-only"
        return 1
      }
      note "building the pinned SharCore ffid at $rev (long: BoringSSL)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$engine_build_dir/shar-core-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked -p sc-ffi) || return 1
      local shar_name shar_lib
      shar_name="$(shar_core_lib_name)"
      chmod +x "$engine_build_dir/shar-core-target/release/$shar_name" 2>/dev/null || true
      shar_lib="$(built "$engine_build_dir/shar-core-target/release/$shar_name")" || return 1
      cp "$shar_lib" "$engine_dir/$shar_name" || return 1
      chmod +x "$engine_dir/$shar_name" 2>/dev/null || true
      cp scripts/run-shar-core.py "$binary" || return 1
      ;;
    openvpn)
      [[ "$(uname -s)" == Linux ]] || { note "official OpenVPN matrix cells are Linux-only"; return 1; }
      note "building the pinned OpenVPN at $rev"
      (cd "upstream/$name" && cmake -S . -B build-matrix -DUNSUPPORTED_BUILDS=ON \
        -DBUILD_TESTING=OFF -DCMAKE_BUILD_TYPE=Release -DENABLE_LZO=OFF \
        -DENABLE_LZ4=OFF -DENABLE_PKCS11=OFF -DUSE_WERROR=OFF &&
        cmake --build build-matrix --target openvpn --parallel) >&2 || return 1
      local openvpn_bin
      openvpn_bin="$(built "upstream/$name/build-matrix/openvpn")" || return 1
      cp "$openvpn_bin" "$engine_dir/openvpn-bin" || return 1
      cp scripts/run-openvpn.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    openvpn3)
      [[ "$(uname -s)" == Linux ]] || { note "official OpenVPN 3 matrix cells are Linux-only"; return 1; }
      note "building the pinned OpenVPN 3 at $rev"
      (cd "upstream/$name" && cmake -S . -B build-matrix -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DUSE_WERROR=OFF && cmake --build build-matrix --target ovpncli --parallel) >&2 || return 1
      local openvpn3_bin
      openvpn3_bin="$(built "upstream/$name/build-matrix/test/ovpncli/ovpncli")" || return 1
      cp "$openvpn3_bin" "$engine_dir/openvpn3-bin" || return 1
      cp scripts/run-openvpn.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    corevpn)
      [[ "$(uname -s)" == Linux ]] || { note "CoreVPN matrix cells are Linux-only"; return 1; }
      note "building the pinned CoreVPN at $rev (long: aws-lc-rs, sqlite)"
      (cd "upstream/$name" && CARGO_TARGET_DIR="$OLDPWD/$engine_dir/corevpn-target" \
        env -u RUSTFLAGS -u CARGO_ENCODED_RUSTFLAGS \
        cargo build --release --locked --ignore-rust-version -p corevpn-cli -p corevpn-server) || return 1
      local corevpn_cli_bin corevpn_server_bin
      corevpn_cli_bin="$(built "$engine_dir/corevpn-target/release/corevpn")" || return 1
      corevpn_server_bin="$(built "$engine_dir/corevpn-target/release/corevpn-server")" || return 1
      cp "$corevpn_cli_bin" "$engine_dir/corevpn-bin" || return 1
      cp "$corevpn_server_bin" "$engine_dir/corevpn-server-bin" || return 1
      cp scripts/run-openvpn.py "$binary" || return 1
      chmod +x "$binary"
      ;;
    *)
      fail "unknown engine source `$name`"
      ;;
  esac
  built "$binary" >/dev/null || return 1
  printf '%s\n' "$rev" >"$binary.rev"
  built "$binary"
}

config_arg_for() {
  case "$1" in
    sing-box) echo short ;;
    zray-core) echo positional ;;
    xray-rs | rxray) echo short ;;
    ours) echo short ;;
    concord) echo short ;;
    juicity | v2raya) echo short ;;
    *) echo long ;;
  esac
}

dialect_for() {
  case "$1" in
    sing-box) echo sing-box ;;
    *) echo xray ;;
  esac
}
