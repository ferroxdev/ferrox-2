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
fetch_geo_asset() {
    asset=$1
    dest="$client/target/$profile/$asset"
    for src in FDeghy/Iran-v2ray-rules Loyalsoldier/v2ray-rules-dat runetfreedom/russia-v2ray-rules-dat; do
        if curl -fsSL --retry 2 --connect-timeout 10 --max-time 300 \
                -o "$dest.gz" "https://github.com/$src/releases/latest/download/$asset.gz" \
            && gzip -dc "$dest.gz" > "$dest" && [ -s "$dest" ]; then
            rm -f "$dest.gz"
            return 0
        fi
        rm -f "$dest.gz"
        if curl -fsSL --retry 2 --connect-timeout 10 --max-time 300 \
                -o "$dest" "https://github.com/$src/releases/latest/download/$asset" \
            && [ -s "$dest" ]; then
            return 0
        fi
    done
    rm -f "$dest"
    return 1
}
for asset in geosite.dat geoip.dat; do
    if [ -f "$root/$asset" ]; then
        cp "$root/$asset" "$client/target/$profile/$asset"
    elif [ -n "${FERROX_ASSET_DIR:-}" ] && [ -f "$FERROX_ASSET_DIR/$asset" ]; then
        cp "$FERROX_ASSET_DIR/$asset" "$client/target/$profile/$asset"
    elif command -v curl >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 \
        && fetch_geo_asset "$asset"; then
        echo "geo asset $asset fetched beside the engine"
    else
        echo "warning: $asset not found and could not be fetched; geosite/geoip rules will fail until it sits beside ferrox-app (or set FERROX_ASSET_DIR)" >&2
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
            # The dll is loaded by the privileged engine, so the archive is pinned by hash and
            # only its amd64 member is taken, by exact name: no unverified or look-alike payload.
            wintun_sha256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
            if command -v sha256sum >/dev/null 2>&1; then
                sha256() { sha256sum "$1" | cut -d' ' -f1; }
            elif command -v shasum >/dev/null 2>&1; then
                sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
            else
                sha256() { echo none; }
            fi
            if curl -fsSL --retry 3 -o "$tmpdir/wintun.zip" https://www.wintun.net/builds/wintun-0.14.1.zip \
                && [ "$(sha256 "$tmpdir/wintun.zip")" = "$wintun_sha256" ] \
                && python3 -c "import zipfile,sys; data=zipfile.ZipFile(sys.argv[1]).read('wintun/bin/amd64/wintun.dll'); open(sys.argv[2],'wb').write(data)" "$tmpdir/wintun.zip" "$client/target/$profile/wintun.dll" ; then
                echo "wintun.dll copied beside the engine"
            else
                echo "warning: wintun.dll not found; Windows TUN mode will fail until it sits beside ferrox-app.exe" >&2
            fi
            rm -rf "$tmpdir"
        fi
        ;;
esac
