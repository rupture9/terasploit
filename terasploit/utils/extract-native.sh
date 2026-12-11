#!/usr/bin/env bash

set -euo pipefail

WHEEL_DIR="wheelhouse"
DEST="native"

architectures=(
    i686
    x86_64
    aarch64
    armv7l
    ppc64le
    s390x
    riscv64
)

mkdir -p "$DEST"

for arch in "${architectures[@]}"; do
    wheel=$(find "$WHEEL_DIR" -maxdepth 1 -type f -name "*_${arch}.whl" -print -quit)

    if [[ -z "$wheel" ]]; then
        printf '[-] Missing wheel for %s\n' "$arch"
        exit 1
    fi

    mkdir -p "$DEST/$arch"

    unzip -p "$wheel" path_native.abi3.so \
        > "$DEST/$arch/path_native.abi3.so"

    if [[ ! -s "$DEST/$arch/path_native.abi3.so" ]]; then
        printf '[-] Extraction failed for %s\n' "$arch"
        exit 1
    fi

    printf '[+] Extracted %s\n' "$arch"
done

printf '\n[+] Native libraries extracted to %s\n' "$DEST"
