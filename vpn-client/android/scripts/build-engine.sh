#!/bin/sh
set -eu
script=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
client=$(CDPATH= cd -- "$script/.." && pwd)
root=$(CDPATH= cd -- "$client/../.." && pwd)
jni="$client/app/src/main/jniLibs"

ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-}}
if [ -z "$ndk" ]; then
    # Android Studio sets sdk.dir in local.properties, not the environment: fall back to the newest installed NDK under the SDK root.
    sdk_dir=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
    if [ -z "$sdk_dir" ] && [ -f "$client/android/local.properties" ]; then
        sdk_dir=$(sed -n 's/^sdk\.dir=//p' "$client/android/local.properties" | head -n 1 | sed 's/\\:/:/g; s/\r$//')
    fi
    if [ -n "$sdk_dir" ]; then
        ndk=$(ls -d "$sdk_dir"/ndk/* 2>/dev/null | sort -V | tail -n 1)
    fi
fi
if [ -z "$ndk" ]; then
    echo "set ANDROID_NDK_HOME or ANDROID_NDK_LATEST_HOME" >&2
    exit 2
fi
prebuilt=$(find "$ndk/toolchains/llvm/prebuilt" -mindepth 1 -maxdepth 1 -type d | head -n 1)
if [ -z "$prebuilt" ] || [ ! -x "$prebuilt/bin/llvm-ar" ]; then
    echo "no LLVM toolchain under $ndk/toolchains/llvm/prebuilt" >&2
    exit 2
fi

profile=release
cargo_profile=release
spawn_profile=release-unwind
spawn_dir=release-unwind
case "${1:-release}" in
    debug) profile=debug; cargo_profile=dev; spawn_profile=dev; spawn_dir=debug ;;
    release) ;;
    *)
        echo "usage: $0 [debug|release]" >&2
        exit 2
        ;;
esac

api=26
# Pinned to one immutable tag per source and verified by hash: these ship in the APK.
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
geo_tag() {
  case "$1" in
    FDeghy/Iran-v2ray-rules) echo 202612081550 ;;
    Loyalsoldier/v2ray-rules-dat) echo 202612072204 ;;
    runetfreedom/russia-v2ray-rules-dat) echo 202612080432 ;;
  esac
}
geo_sha256() {
  case "$1/$2" in
    FDeghy/Iran-v2ray-rules/geosite.dat.gz) echo 44bb35f0e035508bd59442b3498b048d75636a812dc5b2713290ab3c00c3e6ff ;;
    FDeghy/Iran-v2ray-rules/geoip.dat.gz) echo f6997d10a21750ee210ca009c5af8892e346db01f9d487cfdbe9355caae7cb02 ;;
    FDeghy/Iran-v2ray-rules/geosite.dat) echo c40dd6e5a65bd14e1f5a3d881e68c7cf8da583d275b5df1151c7de765b089cde ;;
    FDeghy/Iran-v2ray-rules/geoip.dat) echo bb6ce24c031f9d22130e83c40b13e9483bad662dcf3c63dc3879b7763a6e086a ;;
    Loyalsoldier/v2ray-rules-dat/geosite.dat) echo a663d9d784d01d49cf4fdd1bde073fa84f4fb831696fe098c04eda88ef886784 ;;
    Loyalsoldier/v2ray-rules-dat/geoip.dat) echo 00e3003d790c8e28cc5a177d296226dc0f630c296382abd00e6222064ecdc5a0 ;;
    runetfreedom/russia-v2ray-rules-dat/geosite.dat) echo f3990c612876f94f79b58a0d08d73643a150909950f923046285fc68429f9ffc ;;
    runetfreedom/russia-v2ray-rules-dat/geoip.dat) echo c85eff994bec05525cbced5268fa35c5fc56d10e5a6afb72b5304742c4fa080e ;;
  esac
}
build() {
    target=$1
    abi=$2
    clang="$prebuilt/bin/${target}${api}-clang"
    if [ ! -x "$clang" ]; then
        echo "missing $clang" >&2
        exit 2
    fi
    upper=$(echo "$target" | tr '[:lower:]-' '[:upper:]_')
    env_target=$(echo "$target" | tr '-' '_')
    export ANDROID_NDK_HOME="$ndk"
    export "CARGO_TARGET_${upper}_LINKER=$clang"
    export "CC_$env_target=$clang"
    export "CXX_$env_target=${clang%clang}clang++"
    export "AR_$env_target=$prebuilt/bin/llvm-ar"
    export CLANG_PATH="$clang"
    export "BINDGEN_EXTRA_CLANG_ARGS_$env_target=--target=$target$api"
    export "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384"

    cargo build --manifest-path "$root/Cargo.toml" -p ferrox-app \
        --profile "$cargo_profile" --target "$target" --locked
    mkdir -p "$jni/$abi"
    cp "$root/target/$target/$profile/ferrox-app" "$jni/$abi/libferrox_app.so"
    # The JNI shim builds with unwinding (`release-unwind`): its `catch_unwind` guards are void under the workspace's panic=abort release profile.
    cargo build --manifest-path "$root/Cargo.toml" -p ferrox-spawn --lib \
        --profile "$spawn_profile" --target "$target" --locked
    cp "$root/target/$target/$spawn_dir/libferrox_spawn.so" "$jni/$abi/libferrox_spawn.so"
    geo_dir="$client/app/src/main/assets/geo"
    mkdir -p "$geo_dir"
    for f in geosite.dat geoip.dat; do
        if [ ! -s "$geo_dir/$f" ]; then
            ok=0
            for src in FDeghy/Iran-v2ray-rules Loyalsoldier/v2ray-rules-dat runetfreedom/russia-v2ray-rules-dat; do
                tag=$(geo_tag "$src")
                if curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 \
                    -o "$geo_dir/$f.gz" "https://github.com/$src/releases/download/$tag/$f.gz" \
                    && [ "$(sha256_of "$geo_dir/$f.gz")" = "$(geo_sha256 "$src" "$f.gz")" ] \
                    && gzip -dc "$geo_dir/$f.gz" > "$geo_dir/$f.tmp" && [ -s "$geo_dir/$f.tmp" ]; then
                    rm -f "$geo_dir/$f.gz"
                    mv "$geo_dir/$f.tmp" "$geo_dir/$f"
                    ok=1
                    break
                fi
                rm -f "$geo_dir/$f.gz" "$geo_dir/$f.tmp"
                if curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 \
                    -o "$geo_dir/$f.tmp" "https://github.com/$src/releases/download/$tag/$f" \
                    && [ "$(sha256_of "$geo_dir/$f.tmp")" = "$(geo_sha256 "$src" "$f")" ] \
                    && [ -s "$geo_dir/$f.tmp" ]; then
                    mv "$geo_dir/$f.tmp" "$geo_dir/$f"
                    ok=1
                    break
                fi
            done
            rm -f "$geo_dir/$f.gz" "$geo_dir/$f.tmp"
            if [ "$ok" != 1 ]; then
                echo "warning: geo asset $f unavailable; the engine will stage it at runtime" >&2
            fi
        fi
    done
    libcxx="$prebuilt/sysroot/usr/lib/$target/libc++_shared.so"
    if [ ! -f "$libcxx" ]; then
        libcxx="$prebuilt/sysroot/usr/lib/$target/$api/libc++_shared.so"
    fi
    if [ -f "$libcxx" ]; then
        cp "$libcxx" "$jni/$abi/libc++_shared.so"
    else
        echo "warning: libc++_shared.so not found for $target" >&2
    fi
    echo "$abi: $jni/$abi/libferrox_app.so"
}

build aarch64-linux-android arm64-v8a
build x86_64-linux-android x86_64
