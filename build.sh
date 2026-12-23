#!/usr/bin/env bash
# Builds Goose programs. Everything that needs no sockets goes to a standalone
# build/<name>.elf. Programs that import room or webrtc.sys go to build/<name>,
# with the Linux host from goose-to-wasm, which makes the system calls.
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
    unpack "https://github.com/mewhhaha/wtime/releases/download/v0.18.43/wtime-aot-v0.18.43-x86_64-unknown-linux-gnu.tar.gz" \
        f88f5f37256f60d567390ee7fde8b9b6e710b340927339b79a3afbccb4742983
    wtime_bin="$unpacked/wtime-aot"
fi

# goose-crypto, which the library needs, and what the examples and the tests
# use. Set CRYPTO, H264, PIPEWIRE or GOOSE_HOST to try another checkout.
crypto_commit=5f723fa5523730dd219c5d6da329c6effd03e5f1
pipewire_commit=06d8a725c7d2d3571d8298f5ce3486554172ba90
h264_commit=62ec802fdcef12dcaf8ee6d821a4c6da3230056a
if [[ -z "${CRYPTO:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-crypto/tar.gz/$crypto_commit" e4e4911c5ca9f4a26dd95941826f8ae6ad9e8040620154cacf076ec78d521925
    CRYPTO="$unpacked/goose-crypto-$crypto_commit"
fi
if [[ -z "${H264:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-h264/tar.gz/$h264_commit" dde498a2e1ee8913ef67748a0ad31de78b757659aed2ac6993aa56614f728660
    H264="$unpacked/goose-h264-$h264_commit"
fi
if [[ -z "${PIPEWIRE:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-pipewire/tar.gz/$pipewire_commit" a99eae7bbc9d744209fddc1da7b8fea5fd2c71ee61d6314b559e9884febb9ca9
    PIPEWIRE="$unpacked/goose-pipewire-$pipewire_commit"
fi

# Four files of a repository whose archive is over a gigabyte.
if [[ -z "${GOOSE_HOST:-}" ]]; then
    commit=fafa966294445cb962799fc7e6c05132533e3744
    GOOSE_HOST="build/tools/host-$commit"
    if [[ ! -d "$GOOSE_HOST" ]]; then
        stage=$(mktemp -d build/tools/stage.XXXXXXXX)
        mkdir "$stage/x64"
        for file in x64.goose calls.goose linux.goose x64/numbers.goose; do
            curl -fsSL --retry 3 "https://raw.githubusercontent.com/mewhhaha/goose-to-wasm/$commit/host/linux/$file" -o "$stage/$file"
        done
        (cd "$stage" && sha256sum --check --status) <<'SUMS'
e3097fd64c3338ee3e173f7ae4491b3b2be6789a090897a6cd1ee1e9cfecf926  x64.goose
3f31a1f060fff490d7af48930bd36d944f0fe22f2615e17b15716748ae6b4f3d  calls.goose
9dcc6e95b5156d0a08cc6cdb70285e09a2eb954e454c966a955322b9d1b24b66  linux.goose
b6c7dd16a8b95300bf3686dc0621747f0672acfe49cedf1e20cb479a51726fd8  x64/numbers.goose
SUMS
        mv "$stage" "$GOOSE_HOST"
    fi
fi

# goosew looks for imports next to the main file, so put them all there.
stage=build/stage
rm -rf -- "$stage"
mkdir "$stage"
cp -r src/. "$CRYPTO/src/crypto" "$H264/src/h264" "$PIPEWIRE/src/pipewire" "$stage"
cp tests/*.goose "$stage"
cp "$PIPEWIRE/tests/server.py" "$PIPEWIRE/tests/portal.py" "$stage"     # for tests/screen.py

cp "$GOOSE_HOST/linux.goose" "$stage"
"$goosew_bin" "$GOOSE_HOST/x64.goose" --library --target wasm-direct --wasm-memory64 --wasm-fixed-regions \
    --wasm-max-pages 32 --wasm-outline -O2 -o build/host-x64.wasm

if [[ $# == 0 ]]; then set -- tests/driver.goose src/live.goose src/screen.goose; fi
for source in "$@"; do
    name=${source##*/}
    name=${name%.goose}
    # Sparse stacks give each data stack plain addresses, which the
    # cryptography needs to be fast.
    "$goosew_bin" "$stage/$name.goose" --target wasm-direct --wasm-bundled-host --wasm-memory64 \
        --wasm-sparse-stacks --wasm-max-pages 65536 "$opt" -o "build/$name.wasm"
    link=(--guard-pages -o "build/$name.elf")
    if grep -qE '^import (webrtc\.sys|room);' "$source"; then link=(--guard-pages --host build/host-x64.wasm -o "build/$name"); fi
    # Name the CPU level, or the result only runs on CPUs like the builder's.
    "$wtime_bin" "build/$name.wasm" --backend x64 --target-cpu x86-64-v3 "${link[@]}"
done
