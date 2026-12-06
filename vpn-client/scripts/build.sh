#!/bin/sh
set -eu
client=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
root=$(CDPATH= cd -- "$client/.." && pwd)
profile=${1:-release}
case "$profile" in
    debug) cargo_profile=dev ;;
    release) cargo_profile=release ;;
    *)
        echo "usage: $0 [debug|release]" >&2
        exit 2
        ;;
esac
cargo build --manifest-path "$root/Cargo.toml" -p ferrox-app --profile "$cargo_profile" --locked
cargo build --manifest-path "$client/Cargo.toml" --profile "$cargo_profile" --locked
engine="$root/target/$profile/ferrox-app"
[ -f "$engine.exe" ] && engine="$engine.exe"
cp "$engine" "$client/target/$profile/$(basename -- "$engine")"
echo "engine copied to $client/target/$profile/$(basename -- "$engine")"
# Data assets and the Windows TUN driver sit beside the engine binary, where
# the engine's asset search and the TUN loader look first.
for asset in geosite.dat geoip.dat; do
    if [ -f "$root/$asset" ]; then
        cp "$root/$asset" "$client/target/$profile/$asset"
    elif [ -n "${FERROX_ASSET_DIR:-}" ] && [ -f "$FERROX_ASSET_DIR/$asset" ]; then
        cp "$FERROX_ASSET_DIR/$asset" "$client/target/$profile/$asset"
    else
        echo "warning: $asset not found; geosite/geoip rules will fail until it sits beside ferrox-app" >&2
    fi
done
if [ -f "$root/target/$profile/wintun.dll" ]; then
    cp "$root/target/$profile/wintun.dll" "$client/target/$profile/wintun.dll"
elif [ -f "$root/wintun.dll" ]; then
    cp "$root/wintun.dll" "$client/target/$profile/wintun.dll"
fi
case "$(uname -s 2>/dev/null || true)" in
    MINGW*|MSYS*|CYGWIN*)
        if [ ! -f "$client/target/$profile/wintun.dll" ]; then
            tmpdir=$(mktemp -d)
            if curl -fsSL --retry 3 -o "$tmpdir/wintun.zip" https://www.wintun.net/builds/wintun-0.14.1.zip \
                && python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])" "$tmpdir/wintun.zip" "$tmpdir" \
                && find "$tmpdir" -path '*amd64*wintun.dll' -exec cp {} "$client/target/$profile/wintun.dll" \; ; then
                echo "wintun.dll copied beside the engine"
            else
                echo "warning: wintun.dll not found; Windows TUN mode will fail until it sits beside ferrox-app.exe" >&2
            fi
            rm -rf "$tmpdir"
        fi
        ;;
esac
