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
cp "$root/target/$profile/ferrox-app" "$client/target/$profile/ferrox-app"
echo "engine copied to $client/target/$profile/ferrox-app"
