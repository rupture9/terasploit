#!/usr/bin/env bash
set -euo pipefail

export CIBW_BUILD="${CIBW_BUILD:-cp312-manylinux_*}"
export CIBW_ARCHS_LINUX="${CIBW_ARCHS_LINUX:-x86_64 i686 aarch64 armv7l ppc64le s390x riscv64}"

python -m cibuildwheel --platform linux --output-dir wheelhouse
