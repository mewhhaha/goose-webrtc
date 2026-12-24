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
    pkg=goose-to-wasm-v2026.6-23-linux-x64
    unpack "https://github.com/mewhhaha/goose-to-wasm/releases/download/v2026.6-23/$pkg.tar.gz" \
        53a0b3e3e104bd6852d681755c4246b6ef960a91c3e1cae66d7a8abcff6bf557
    goosew_bin="$unpacked/$pkg/bin/goosew"
fi
if [[ -n "${WTIME_AOT:-}" ]]; then
    wtime_bin="$WTIME_AOT"
else
    unpack "https://github.com/mewhhaha/wtime/releases/download/v0.18.44/wtime-aot-v0.18.44-x86_64-unknown-linux-gnu.tar.gz" \
        0bb590e89e2fab0bd555bb57979437295bf377031919eaa9587de7ce876e5cbb
    wtime_bin="$unpacked/wtime-aot"
fi

# goose-crypto, which the library needs, and what the examples and the tests
# use. Set CRYPTO, H264, PIPEWIRE or GOOSE_HOST to try another checkout.
crypto_commit=0f2cd7e778eef7ba3eaf3cee296728a6657893be
pipewire_commit=381f0fb2789d63dc553f6698d829195953892043
h264_commit=62ec802fdcef12dcaf8ee6d821a4c6da3230056a
if [[ -z "${CRYPTO:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-crypto/tar.gz/$crypto_commit" 780c9cfd77c2e15423b5062f7e708449c807702222d51ac10aceca30b6e58293
    CRYPTO="$unpacked/goose-crypto-$crypto_commit"
fi
if [[ -z "${H264:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-h264/tar.gz/$h264_commit" dde498a2e1ee8913ef67748a0ad31de78b757659aed2ac6993aa56614f728660
    H264="$unpacked/goose-h264-$h264_commit"
fi
if [[ -z "${PIPEWIRE:-}" ]]; then
    unpack "https://codeload.github.com/mewhhaha/goose-pipewire/tar.gz/$pipewire_commit" 8426b50391f0f907eda8a458fcf3932504555807a96615cffc439f2591ad5e25
    PIPEWIRE="$unpacked/goose-pipewire-$pipewire_commit"
fi

# The release of goosew has the Linux host beside its bin directory.
GOOSE_HOST=${GOOSE_HOST:-$(dirname "$goosew_bin")/../host/linux}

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
