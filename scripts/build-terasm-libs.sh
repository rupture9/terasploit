#!/usr/bin/env bash
set -Eeuo pipefail

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOURCE_DIR="$PROJECT_DIR/source"
BUILD_ROOT="$PROJECT_DIR/build"

KEYSTONE_REPOSITORY="https://github.com/keystone-engine/keystone.git"
KEYSTONE_COMMIT="dc7932ef2b2c4a793836caec6ecab485005139d6"

BUILD_JOBS="${BUILD_JOBS:-2}"
ARCHS="${ARCHS:-x86_64 i686 aarch64 armv7l ppc64le s390x}"

DOCKER=()

GREEN='\033[0;32m'
NC='\033[0m'

# Print a green information banner.
info() {
    printf "${GREEN}[+]${NC} %s\n" "$*"
}

# Run a command with root privileges.
as_root() {
    if [[ "$EUID" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        printf 'Error: root privileges are required.\n' >&2
        return 1
    fi
}

# Install Docker and QEMU on the host.
install_dependencies() {
    info "Installing host dependencies..."

    if ! command -v apt-get >/dev/null 2>&1; then
        printf 'Error: this installer requires an apt-based distribution.\n' >&2
        exit 1
    fi

    as_root apt-get update

    local packages=(
        ca-certificates
        git
        qemu-user-static
        binfmt-support
    )

    # Preserve an existing Docker installation.
    if ! command -v docker >/dev/null 2>&1; then
        packages+=(docker.io)
    fi

    as_root apt-get install -y --no-install-recommends "${packages[@]}"

    if ! command -v docker >/dev/null 2>&1; then
        printf 'Error: Docker installation failed.\n' >&2
        exit 1
    fi

    info "Starting Docker service..."

    if command -v systemctl >/dev/null 2>&1; then
        as_root systemctl enable --now docker ||
            as_root service docker start
    else
        as_root service docker start
    fi

    if docker info >/dev/null 2>&1; then
        DOCKER=(docker)
    elif command -v sudo >/dev/null 2>&1 &&
         sudo docker info >/dev/null 2>&1; then
        DOCKER=(sudo docker)
    else
        printf 'Error: unable to access the Docker daemon.\n' >&2
        exit 1
    fi

    info "Registering QEMU emulators..."

    "${DOCKER[@]}" run --privileged --rm \
        tonistiigi/binfmt --install all

    info "Docker and QEMU are ready."
}

# Clone the pinned Keystone source.
clone_source() {
    info "Preparing Keystone directories..."

    mkdir -p "$PROJECT_DIR"
    mkdir -p "$SOURCE_DIR"
    mkdir -p "$BUILD_ROOT"

    info "Source directory: $SOURCE_DIR"
    info "Build directory:  $BUILD_ROOT"

    info "Preparing Keystone source..."

    if [[ ! -d "$SOURCE_DIR/.git" ]]; then
        if [[ -n "$(find "$SOURCE_DIR" -mindepth 1 -maxdepth 1 -print -quit)" ]]; then
            printf 'Error: source directory exists and is not a Git repository: %s\n' \
                "$SOURCE_DIR" >&2
            exit 1
        fi

        git -C "$SOURCE_DIR" init
        git -C "$SOURCE_DIR" remote add origin "$KEYSTONE_REPOSITORY"
    fi

    git -C "$SOURCE_DIR" remote set-url origin "$KEYSTONE_REPOSITORY"

    git -C "$SOURCE_DIR" fetch --depth 1 origin "$KEYSTONE_COMMIT"
    git -C "$SOURCE_DIR" checkout --detach FETCH_HEAD

    info "Keystone commit: $KEYSTONE_COMMIT"
}

# Translate architecture names into Docker platforms.
platform_for() {
    case "$1" in
        x86_64)
            printf 'linux/amd64'
            ;;
        i686)
            printf 'linux/386'
            ;;
        aarch64)
            printf 'linux/arm64'
            ;;
        armv7l)
            printf 'linux/arm/v7'
            ;;
        ppc64le)
            printf 'linux/ppc64le'
            ;;
        s390x)
            printf 'linux/s390x'
            ;;
        *)
            printf 'Error: unsupported architecture: %s\n' "$1" >&2
            return 1
            ;;
    esac
}

# Select the Debian image for an architecture.
image_for() {
    case "$1" in
        ppc64le|s390x)
            printf 'debian:trixie-slim'
            ;;
        *)
            printf 'debian:bookworm-slim'
            ;;
    esac
}

# Build Keystone for one architecture.
build_architecture() {
    local arch="$1"
    local platform
    local image
    local output_dir

    platform="$(platform_for "$arch")"
    image="$(image_for "$arch")"
    output_dir="$BUILD_ROOT/$arch"

    printf '\n'
    printf '%s\n' '============================================'
    info "Building Keystone for $arch"
    info "Docker platform: $platform"
    info "Container image: $image"
    printf '%s\n' '============================================'

    mkdir -p "$output_dir"

    "${DOCKER[@]}" run --rm \
        --platform "$platform" \
        -e BUILD_JOBS="$BUILD_JOBS" \
        -v "$SOURCE_DIR:/source" \
        -v "$output_dir:/output" \
        "$image" \
        bash -s <<'CONTAINER_SCRIPT'

set -Eeuo pipefail

GREEN='\033[0;32m'
NC='\033[0m'

info() {
    printf "${GREEN}[+]${NC} %s\n" "$*"
}

info "Installing build dependencies..."

apt-get update

apt-get install -y --no-install-recommends \
    build-essential \
    ca-certificates \
    cmake \
    git \
    ninja-build \
    python3 \
    autotools-dev \
    file

info "Preparing Keystone source..."

# Update LLVM's legacy config.guess.
install -m 755 \
    /usr/share/misc/config.guess \
    /source/llvm/cmake/config.guess

# Fix the CMP0051 policy for newer CMake versions.
sed -i 's/CMP0051 OLD/CMP0051 NEW/g' \
    /source/CMakeLists.txt \
    /source/llvm/CMakeLists.txt

BUILD_DIR="/tmp/keystone-build"

mkdir -p "$BUILD_DIR"

CMAKE_EXTRA_ARGS=()

CMAKE_VERSION="$(cmake --version | head -n 1 | awk '{print $3}')"
CMAKE_MAJOR="${CMAKE_VERSION%%.*}"

if [[ "$CMAKE_MAJOR" -ge 4 ]]; then
    CMAKE_EXTRA_ARGS+=(
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5
    )
fi

info "Configuring Keystone..."

cmake \
    -S /source \
    -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DBUILD_SHARED_LIBS=ON \
    -DLLVM_TARGETS_TO_BUILD=all \
    -DLLVM_INCLUDE_EXAMPLES=OFF \
    -DLLVM_INCLUDE_TESTS=OFF \
    -DLLVM_INCLUDE_BENCHMARKS=OFF \
    -DLLVM_INCLUDE_DOCS=OFF \
    -DLLVM_ENABLE_TERMINFO=OFF \
    -DLLVM_ENABLE_ZLIB=OFF \
    -DLLVM_ENABLE_ZSTD=OFF \
    -DLLVM_ENABLE_LIBXML2=OFF \
    -DLLVM_ENABLE_ASSERTIONS=OFF \
    -DKEYSTONE_BUILD_SHARED=ON \
    -DKEYSTONE_BUILD_STATIC=OFF \
    -DKEYSTONE_BUILD_TESTS=OFF \
    -DKEYSTONE_BUILD_EXAMPLES=OFF \
    -DKEYSTONE_BUILD_LIBS_ONLY=ON \
    "${CMAKE_EXTRA_ARGS[@]}"

info "Compiling Keystone..."

cmake --build "$BUILD_DIR" --parallel "$BUILD_JOBS"

info "Locating shared library..."

LIBRARY="$(find "$BUILD_DIR" \
    -type f \
    -name 'libkeystone.so*' \
    -print -quit)"

if [[ -z "$LIBRARY" ]]; then
    printf 'Error: libkeystone.so was not generated.\n' >&2
    exit 1
fi

info "Found: $LIBRARY"

info "Installing shared library..."

install -m 755 "$LIBRARY" /output/libkeystone.so

info "Checking shared library..."

file /output/libkeystone.so

info "Build completed successfully."

CONTAINER_SCRIPT

    info "Output: $output_dir/libkeystone.so"
}

# Main entry point.
main() {
    local arch
    local -a architecture_list

    if [[ "$BUILD_JOBS" -lt 1 ]]; then
        printf 'Error: BUILD_JOBS must be at least 1.\n' >&2
        exit 1
    fi

    read -r -a architecture_list <<< "$ARCHS"

    if [[ "${#architecture_list[@]}" -eq 0 ]]; then
        printf 'Error: no architectures specified.\n' >&2
        exit 1
    fi

    install_dependencies
    clone_source

    for arch in "${architecture_list[@]}"; do
        build_architecture "$arch"
    done

    printf '\n'
    printf '%s\n' '============================================'
    info "All builds completed."
    info "Libraries are available in: $BUILD_ROOT"
    printf '%s\n' '============================================'

    find "$BUILD_ROOT" \
        -type f \
        -name 'libkeystone.so' \
        -print
}

main "$@"
