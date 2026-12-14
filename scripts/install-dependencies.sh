#!/usr/bin/env bash
set -Eeuo pipefail

# Terasploit dependency installer

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Versions
gradle_version="8.9"
android_tools_version="15859902"
android_api="35"
build_tools_version="35.0.0"

# Installation paths
gradle_dir="$root_dir/data/gradle"
gradle_home="$gradle_dir/gradle-$gradle_version"

android_home="/opt/android-sdk"
android_tools="$android_home/cmdline-tools/latest"

# Temporary workspace
temp_dir="$(mktemp -d /tmp/terasploit-deps.XXXXXXXX)"

# Colors
if [[ -t 1 ]]; then
    reset='\033[0m'
    bold='\033[1m'
    red='\033[0;31m'
    green='\033[0;32m'
    yellow='\033[0;33m'
    blue='\033[0;34m'
    cyan='\033[0;36m'
else
    reset=''
    bold=''
    red=''
    green=''
    yellow=''
    blue=''
    cyan=''
fi

# Output
banner() {
    printf '\n%b%s%b\n' "$cyan$bold" "$1" "$reset"
}

log() {
    printf '%b[*]%b %s\n' "$blue" "$reset" "$1"
}

success() {
    printf '%b[+]%b %s\n' "$green" "$reset" "$1"
}

skip() {
    printf '%b[=]%b %s\n' "$yellow" "$reset" "$1"
}

warn() {
    printf '%b[!]%b %s\n' "$yellow" "$reset" "$1" >&2
}

fail() {
    printf '%b[ERROR]%b %s\n' "$red$bold" "$reset" "$1" >&2
    exit 1
}

# Cleanup
cleanup() {
    local status=$?

    trap - EXIT

    if [[ -n "$temp_dir" &&
          "$temp_dir" == /tmp/terasploit-deps.* &&
          -d "$temp_dir" &&
          ! -L "$temp_dir" ]]; then
        rm -rf -- "$temp_dir"
    fi

    if (( status != 0 )); then
        printf '\n%b[ERROR]%b Installation failed.\n' "$red$bold" "$reset" >&2
    fi

    exit "$status"
}

trap cleanup EXIT

# Error reporting
on_error() {
    local status=$?
    printf '\n%b[ERROR]%b Command failed at line %s (exit %s).\n' \
        "$red$bold" "$reset" "$1" "$status" >&2
    exit "$status"
}

trap 'on_error "$LINENO"' ERR

# Requirements
command -v sudo >/dev/null 2>&1 || fail "sudo is required."
command -v apt-get >/dev/null 2>&1 || fail "Debian-based distribution required."
command -v dpkg-query >/dev/null 2>&1 || fail "dpkg-query is required."

# Check root directory
[[ -d "$root_dir" ]] || fail "Framework directory not found."
[[ -f "$root_dir/pyproject.toml" ]] || fail "pyproject.toml not found."

# Package detection
package_installed() {
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null |
        grep -q '^install ok installed$'
}

# Install only missing packages
install_packages() {
    local packages=("$@")
    local missing=()
    local package

    for package in "${packages[@]}"; do
        if package_installed "$package"; then
            skip "$package is already installed."
        else
            missing+=("$package")
        fi
    done

    if ((${#missing[@]})); then
        log "Installing ${#missing[@]} missing packages..."

        sudo apt-get install -y "${missing[@]}"
    fi
}

# Version detection
java_major_version() {
    local version

    version="$(java -version 2>&1 | head -n 1)"
    version="${version#*version \"}"
    version="${version%%.*}"

    if [[ "$version" == "1" ]]; then
        printf '1'
    else
        printf '%s' "$version"
    fi
}

gradle_is_valid() {
    [[ -x "$gradle_home/bin/gradle" ]] || return 1

    "$gradle_home/bin/gradle" --version 2>/dev/null |
        grep -Eq "^Gradle $gradle_version$"
}

# Banner
clear 2>/dev/null || true

banner "========================================
       TERASPLOIT DEPENDENCY SETUP
========================================"

log "Framework: $root_dir"

# --------------------------------------------------
# System dependencies
# --------------------------------------------------

banner "[1/6] SYSTEM DEPENDENCIES"

install_packages \
    python3 \
    python3-pip \
    python3-impacket \
    python3-paramiko \
    openjdk-21-jdk \
    wget \
    curl \
    unzip \
    zip \
    ca-certificates

success "System dependencies verified."

# --------------------------------------------------
# Java
# --------------------------------------------------

banner "[2/6] JAVA DEVELOPMENT KIT"

if ! command -v java >/dev/null 2>&1 ||
   ! command -v javac >/dev/null 2>&1 ||
   [[ "$(java_major_version)" != "21" ]]; then

    fail "Java JDK 21 is not correctly configured. Check your Java alternatives."
fi

java -version
javac -version

success "OpenJDK 21 verified."

# --------------------------------------------------
# Android SDK
# --------------------------------------------------

banner "[3/6] ANDROID SDK"

if [[ ! -x "$android_tools/bin/sdkmanager" ]]; then
    log "Android command-line tools not found."

    android_archive="$temp_dir/commandlinetools.zip"
    android_extract="$temp_dir/android-tools"

    mkdir -p "$android_extract"

    log "Downloading Android command-line tools..."

    wget -q --show-progress \
        "https://dl.google.com/android/repository/commandlinetools-linux-${android_tools_version}_latest.zip" \
        -O "$android_archive"

    echo "4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583  $android_archive" \
        | sha256sum -c -

    unzip -q "$android_archive" -d "$android_extract"

    sudo mkdir -p "$android_home/cmdline-tools"

    if [[ -e "$android_tools" ]]; then
        fail "Invalid existing Android command-line tools installation."
    fi

    sudo mkdir -p "$android_tools"

    sudo cp -a "$android_extract/cmdline-tools/." "$android_tools/"

    success "Android command-line tools installed."
else
    skip "Android command-line tools already installed."
fi

# Ensure the SDK root belongs to the current user on fresh installs.
sudo mkdir -p "$android_home"

if [[ ! -w "$android_home" ]]; then
    fail "Android SDK directory is not writable: $android_home. Check its ownership and permissions."
fi

export ANDROID_HOME="$android_home"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

sdkmanager_bin="$android_tools/bin/sdkmanager"

[[ -x "$sdkmanager_bin" ]] || fail "sdkmanager executable not found."

# Check installed SDK components
log "Checking Android SDK components..."

sdk_list="$temp_dir/sdk-installed.txt"

"$sdkmanager_bin" --sdk_root="$ANDROID_HOME" --list_installed \
    > "$sdk_list"

sdk_components=(
    "platform-tools"
    "platforms;android-$android_api"
    "build-tools;$build_tools_version"
)

missing_components=()

for component in "${sdk_components[@]}"; do
    if grep -Fq "$component" "$sdk_list"; then
        skip "$component already installed."
    else
        missing_components+=("$component")
    fi
done

if ((${#missing_components[@]})); then
    log "Installing missing Android SDK components..."

    "$sdkmanager_bin" \
        --sdk_root="$ANDROID_HOME" \
        "${missing_components[@]}"
else
    success "All requested Android SDK components are installed."
fi

log "Checking Android SDK licenses..."

yes | "$sdkmanager_bin" \
    --sdk_root="$ANDROID_HOME" \
    --licenses >/dev/null

success "Android SDK verified."

# --------------------------------------------------
# Gradle
# --------------------------------------------------

banner "[4/6] GRADLE $gradle_version"

if gradle_is_valid; then
    skip "Gradle $gradle_version already installed."
else
    log "Installing Gradle $gradle_version..."

    gradle_archive="$temp_dir/gradle.zip"
    gradle_extract="$temp_dir/gradle-extract"

    mkdir -p "$gradle_extract" "$gradle_dir"

    wget -q --show-progress \
        "https://services.gradle.org/distributions/gradle-$gradle_version-bin.zip" \
        -O "$gradle_archive"

    unzip -q "$gradle_archive" -d "$gradle_extract"

    [[ -x "$gradle_extract/gradle-$gradle_version/bin/gradle" ]] ||
        fail "Invalid Gradle distribution."

    if [[ -e "$gradle_home" ]]; then
        fail "An invalid Gradle installation already exists at $gradle_home. Remove or repair it manually."
    fi

    mv "$gradle_extract/gradle-$gradle_version" "$gradle_home"

    gradle_is_valid || fail "Gradle installation verification failed."

    success "Gradle $gradle_version installed."
fi

# --------------------------------------------------
# Python dependencies
# --------------------------------------------------

banner "[5/6] PYTHON DEPENDENCIES"

log "Checking Python installation..."

python3 --version

log "Installing Terasploit project dependencies..."

python3 -m pip install \
    --editable "$root_dir" \
    --break-system-packages

success "Python project dependencies verified."

# --------------------------------------------------
# Environment configuration
# --------------------------------------------------

banner "[6/6] ENVIRONMENT CONFIGURATION"

configure_profile() {
    local profile="$1"

    [[ -f "$profile" ]] || return 0

    if grep -qF '# Terasploit Android SDK' "$profile"; then
        skip "Android environment already configured in $profile."
        return 0
    fi

    cat >> "$profile" <<'EOF'

# Terasploit Android SDK
export ANDROID_HOME="/opt/android-sdk"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
EOF

    success "Configured $profile."
}

configure_profile "$HOME/.bashrc"
configure_profile "$HOME/.zshrc"

# --------------------------------------------------
# Final verification
# --------------------------------------------------

banner "========================================
          INSTALLATION SUMMARY
========================================"

python3 --version
java -version
javac -version
adb version

"$gradle_home/bin/gradle" --version

printf '\n'
printf '%bAndroid SDK:%b %s\n' "$cyan" "$reset" "$ANDROID_HOME"
printf '%bGradle:%b      %s\n' "$cyan" "$reset" "$gradle_home"
printf '%bFramework:%b   %s\n' "$cyan" "$reset" "$root_dir"

printf '\n%b%s%b\n' "$green$bold" \
    "All Terasploit dependencies are ready!" "$reset"

printf '\n'