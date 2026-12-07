#!/bin/sh
set -eu
script=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
client=$(CDPATH= cd -- "$script/.." && pwd)
root=$(CDPATH= cd -- "$client/../.." && pwd)
jni="$client/app/src/main/jniLibs"

ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-}}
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
case "${1:-release}" in
    debug) profile=debug; cargo_profile=dev ;;
    release) ;;
    *)
        echo "usage: $0 [debug|release]" >&2
        exit 2
        ;;
esac

api=26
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
    cargo build --manifest-path "$root/Cargo.toml" -p ferrox-spawn --lib \
        --profile "$cargo_profile" --target "$target" --locked
    cp "$root/target/$target/$profile/libferrox_spawn.so" "$jni/$abi/libferrox_spawn.so"
    geo_dir="$client/app/src/main/assets/geo"
    mkdir -p "$geo_dir"
    for f in geosite.dat geoip.dat; do
        if [ ! -s "$geo_dir/$f" ]; then
            ok=0
            for src in FDeghy/Iran-v2ray-rules Loyalsoldier/v2ray-rules-dat runetfreedom/russia-v2ray-rules-dat; do
                if curl -fsSL --retry 3 --connect-timeout 10 --max-time 300 \
                    -o "$geo_dir/$f.tmp" "https://github.com/$src/releases/latest/download/$f" \
                    && [ -s "$geo_dir/$f.tmp" ]; then
                    mv "$geo_dir/$f.tmp" "$geo_dir/$f"
                    ok=1
                    break
                fi
            done
            rm -f "$geo_dir/$f.tmp"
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

# APK assets land in the directory Engine.kt points FERROX_ASSET_DIR at.
assets="$client/app/src/main/assets"
for asset in geosite.dat geoip.dat; do
    if [ -f "$root/$asset" ]; then
        mkdir -p "$assets"
        cp "$root/$asset" "$assets/$asset"
    elif [ -n "${FERROX_ASSET_DIR:-}" ] && [ -f "$FERROX_ASSET_DIR/$asset" ]; then
        mkdir -p "$assets"
        cp "$FERROX_ASSET_DIR/$asset" "$assets/$asset"
    else
        echo "warning: $asset not found; geosite/geoip rules will fail on Android until it is bundled" >&2
    fi
done
