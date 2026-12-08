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
# Pinned to one immutable release tag per source; re-pin when the tag's assets rotate.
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
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
fetch_geo_asset() {
    asset=$1
    dest="$client/target/$profile/$asset"
    for src in FDeghy/Iran-v2ray-rules Loyalsoldier/v2ray-rules-dat runetfreedom/russia-v2ray-rules-dat; do
        if curl -fsSL --retry 2 --connect-timeout 10 --max-time 300 \
                -o "$dest.gz" "https://github.com/$src/releases/download/$(geo_tag "$src")/$asset.gz" \
            && [ "$(sha256_of "$dest.gz")" = "$(geo_sha256 "$src" "$asset.gz")" ] \
            && gzip -dc "$dest.gz" > "$dest" && [ -s "$dest" ]; then
            rm -f "$dest.gz"
            return 0
        fi
        rm -f "$dest.gz"
        if curl -fsSL --retry 2 --connect-timeout 10 --max-time 300 \
                -o "$dest" "https://github.com/$src/releases/download/$(geo_tag "$src")/$asset" \
            && [ "$(sha256_of "$dest")" = "$(geo_sha256 "$src" "$asset")" ] \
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
