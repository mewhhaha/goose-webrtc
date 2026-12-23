#!/usr/bin/env bash
# Builds Goose programs. Everything that needs no sockets goes to
# build/<name>.wasm and a standalone build/<name>.elf. Programs that import
# room or webrtc.sys go through Clang to build/<name>, since wtime-aot cannot
# open sockets yet.
set -euo pipefail
cd "$(dirname "$0")"
if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "The pinned build tools require Linux x86-64" >&2
    exit 1
fi

opt=${GOOSE_OPT:--O2}
case "$opt" in -O0|-O2) ;; *) echo "GOOSE_OPT must be -O0 or -O2" >&2; exit 2 ;; esac
mkdir -p build/tools

# Downloads a pinned archive once and unpacks it into build/tools.
unpack() {
    local url="$1" sha="$2" dir="build/tools/$2" stage
    if [[ ! -d "$dir" ]]; then
        stage=$(mktemp -d build/tools/stage.XXXXXXXX)
        curl -fsSL --retry 3 "$url" -o "$stage/archive"
        echo "$sha  $stage/archive" | sha256sum --check --status
        mkdir "$stage/out"
        tar -xzf "$stage/archive" -C "$stage/out"
        mv "$stage/out" "$dir"
        rm -rf -- "$stage"
    fi
    unpacked="$dir"
}

if [[ -n "${GOOSEW:-}" ]]; then
    goosew_bin="$GOOSEW"
else
    pkg=goose-to-wasm-v2026.6-20-linux-x64
    unpack "https://github.com/mewhhaha/goose-to-wasm/releases/download/v2026.6-20/$pkg.tar.gz" \
        c354a565381baf6db98931e118c3edc817a9a3ba312c9a41d1fac07ed6f736c7
    goosew_bin="$unpacked/$pkg/bin/goosew"
fi
if [[ -n "${WTIME_AOT:-}" ]]; then
    wtime_bin="$WTIME_AOT"
else
    unpack "https://github.com/mewhhaha/wtime/releases/download/v0.18.39/wtime-aot-v0.18.39-x86_64-unknown-linux-gnu.tar.gz" \
        1956ca338902ad0500a88e5eae6175e3a6d82d78ddd7e0bada488abba69bd2b0
    wtime_bin="$unpacked/wtime-aot"
fi

# goose-crypto, which the library needs, and what the examples and the tests
# use. Set CRYPTO, H264 or PIPEWIRE to try another checkout.
crypto_commit=5f723fa5523730dd219c5d6da329c6effd03e5f1
pipewire_commit=7c4e5da96b2ba210d3d37d655ea900c70f11955a
h264_commit=e3519b7c383ed2169892e34c5709abab9cf7c28d
if [[ -z "${CRYPTO:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-crypto/tar.gz/$crypto_commit" e4e4911c5ca9f4a26dd95941826f8ae6ad9e8040620154cacf076ec78d521925
    CRYPTO="$unpacked/goose-crypto-$crypto_commit"
fi
if [[ -z "${H264:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-h264/tar.gz/$h264_commit" a30fdcccaa597ffa62164cbb7e87f0ddc4d254759e0adcaa5d6c6518153faf6a
    H264="$unpacked/goose-h264-$h264_commit"
fi
if [[ -z "${PIPEWIRE:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-pipewire/tar.gz/$pipewire_commit" ce38d1c85d3238771e493b38d9faa4b6c251221d270bd0b2e7ffb53655f64bbd
    PIPEWIRE="$unpacked/goose-pipewire-$pipewire_commit"
fi

# goosew looks for imports next to the main file, so put them all there.
stage=build/stage
rm -rf -- "$stage"
mkdir "$stage"
cp -r src/. "$CRYPTO/src/crypto" "$H264/src/h264" "$PIPEWIRE/src/pipewire" "$stage"
cp tests/*.goose "$stage"
cp "$PIPEWIRE/tests/server.py" "$PIPEWIRE/tests/portal.py" "$stage"     # for tests/screen.py

if [[ $# == 0 ]]; then set -- tests/driver.goose src/live.goose src/screen.goose; fi
for source in "$@"; do
    name=${source##*/}
    name=${name%.goose}
    if grep -qE '^import (webrtc\.sys|room);' "$source"; then
        "$goosew_bin" "$stage/$name.goose" --target native "$opt" -o "build/$name.c"
        "${CC:-clang}" "$opt" -w "build/$name.c" -o "build/$name" -lm -ldl -lpthread -l:libatomic.so.1
        continue
    fi
    # Sparse stacks give each data stack plain addresses, which the
    # cryptography needs to be fast.
    "$goosew_bin" "$stage/$name.goose" --target wasm-direct --wasm-bundled-host --wasm-memory64 \
        --wasm-sparse-stacks --wasm-max-pages 65536 "$opt" -o "build/$name.wasm"
    # Name the CPU level, or the result only runs on CPUs like the builder's.
    "$wtime_bin" "build/$name.wasm" --backend x64 --target-cpu x86-64-v3 --guard-pages -o "build/$name.elf"
done
