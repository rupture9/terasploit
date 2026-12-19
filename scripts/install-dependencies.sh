#!/usr/bin/env bash
set -Eeuo pipefail

# Terasploit cross-distribution dependency installer.
# Requires Bash; invoke this single installer directly from the project root.

# =============================================================================
# Configuration
# =============================================================================

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python_version="3.14"
java_version="21"
gradle_version="8.9"
android_tools_version="15859902"
android_tools_checksum="4e4c464f145a7512b57d088ac6c278c03c9eea610886b35a5e0804e74eedf583"
android_api="35"
build_tools_version="35.0.0"

python_install_dir="$root_dir/data/python"
gradle_dir="$root_dir/data/gradle"
gradle_home="$gradle_dir/gradle-$gradle_version"
jdk_dir="$root_dir/data/jdk-$java_version"
android_home="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
android_tools="$android_home/cmdline-tools/latest"

# Populated as installation proceeds; read by configure_profile() at the end.
java_home=""
python_bin=""
python_scripts=""
android_available=0

# =============================================================================
# Output helpers
# =============================================================================

if [[ -t 1 ]]; then
    reset='\033[0m'; bold='\033[1m'
    red='\033[0;31m'; green='\033[0;32m'; yellow='\033[0;33m'
    blue='\033[0;34m'; cyan='\033[0;36m'
else
    reset=''; bold=''; red=''; green=''; yellow=''; blue=''; cyan=''
fi

banner()  { printf '\n%b%s%b\n' "$cyan$bold" "$1" "$reset"; }
log()     { printf '%b[*]%b %s\n' "$blue" "$reset" "$1"; }
success() { printf '%b[+]%b %s\n' "$green" "$reset" "$1"; }
skip()    { printf '%b[=]%b %s\n' "$yellow" "$reset" "$1"; }
warn()    { printf '%b[!]%b %s\n' "$yellow" "$reset" "$1" >&2; }
fail()    { printf '%b[ERROR]%b %s\n' "$red$bold" "$reset" "$1" >&2; exit 1; }

# =============================================================================
# Error / cleanup handling
# =============================================================================

temp_dir=""

cleanup() {
    local status=$?
    trap - EXIT
    if [[ -n "$temp_dir" && -d "$temp_dir" && "$temp_dir" == /tmp/terasploit-deps.* ]]; then
        rm -rf -- "$temp_dir"
    fi
    if ((status != 0)); then
        printf '\n%b[ERROR]%b Installation failed.\n' "$red$bold" "$reset" >&2
    fi
    exit "$status"
}

on_error() {
    local status=$?
    printf '\n%b[ERROR]%b Command failed at line %s (exit %s).\n' \
        "$red$bold" "$reset" "$1" "$status" >&2
    exit "$status"
}

trap cleanup EXIT
trap 'on_error "$LINENO"' ERR

# =============================================================================
# Generic helpers
# =============================================================================

command_exists() { command -v "$1" >/dev/null 2>&1; }

download_file() {
    local url="$1" destination="$2"
    if command_exists curl; then
        curl --fail --location --retry 3 --connect-timeout 20 --output "$destination" "$url"
    elif command_exists wget; then
        wget --quiet --show-progress --tries=3 --timeout=20 --output-document="$destination" "$url"
    else
        fail "Neither curl nor wget is available to download $url."
    fi
}

# Verifies that `file` matches the given sha256 checksum, failing with `label`
# in the error message otherwise.
verify_sha256() {
    local file="$1" expected_checksum="$2" label="$3"
    command_exists sha256sum || fail "sha256sum is required to verify $label."
    printf '%s  %s\n' "$expected_checksum" "$file" | sha256sum --check --status ||
        fail "$label checksum verification failed."
}

# Downloads a zip/tar.gz archive, verifies its checksum, and extracts it into
# a fresh directory under $temp_dir. Prints the extraction directory on stdout.
#
#   fetch_and_extract_archive <url> <checksum> <label> <archive-kind: zip|tar.gz> [--strip-components=N]
fetch_and_extract_archive() {
    local url="$1" expected_checksum="$2" label="$3" kind="$4" strip_components="${5:-}"
    local archive="$temp_dir/$label.archive"
    local extract_dir="$temp_dir/$label-extract"

    download_file "$url" "$archive"
    verify_sha256 "$archive" "$expected_checksum" "$label"

    mkdir -p "$extract_dir"
    case "$kind" in
        zip) unzip -q "$archive" -d "$extract_dir" ;;
        tar.gz)
            local strip_flag=()
            [[ -n "$strip_components" ]] && strip_flag=(--strip-components="$strip_components")
            tar -xzf "$archive" "${strip_flag[@]}" -C "$extract_dir"
            ;;
        *) fail "Unknown archive kind: $kind" ;;
    esac

    printf '%s\n' "$extract_dir"
}

# =============================================================================
# Preflight checks and privilege setup
# =============================================================================

[[ -d "$root_dir" && -f "$root_dir/pyproject.toml" ]] || fail "Terasploit project root or pyproject.toml not found."
[[ -f /etc/os-release ]] || fail "Cannot identify this Linux distribution (/etc/os-release is missing)."

# The installer uses uv temporarily to provision Python and bootstrap pip.
# Terasploit itself is installed editable into the selected Python interpreter.
temp_dir="$(mktemp -d /tmp/terasploit-deps.XXXXXXXX)"

source /etc/os-release
os_id="${ID:-unknown}"
architecture="$(uname -m)"

privilege=()
if ((EUID == 0)) && [[ -n "${SUDO_USER:-}" ]]; then
    fail "Do not run the entire installer with sudo. Run it as your normal user; it invokes sudo only for system package installation."
elif ((EUID == 0)); then
    : # Already root; no privilege escalation command needed.
elif command_exists sudo; then
    privilege=(sudo)
elif command_exists doas; then
    privilege=(doas)
else
    fail "Run as root or install sudo/doas to provision system packages."
fi

run_privileged() { "${privilege[@]}" "$@"; }

# =============================================================================
# Package manager detection
# =============================================================================

# Select a package manager from the actual available executable, rather than
# assuming that /etc/os-release's ID alone is sufficient.
package_manager=""
for candidate in apt-get:apt dnf:dnf yum:yum pacman:pacman zypper:zypper apk:apk; do
    executable="${candidate%%:*}"
    name="${candidate##*:}"
    if command_exists "$executable"; then
        package_manager="$name"
        break
    fi
done
[[ -n "$package_manager" ]] || fail "Unsupported package manager. Supported managers: apt, dnf, yum, pacman, zypper, apk."

base_packages=(ca-certificates curl unzip zip tar coreutils grep sed nasm llvm binutils)
case "$package_manager" in
    apt)              java_package="openjdk-21-jdk" ;;
    dnf|yum|zypper)   java_package="java-21-openjdk-devel" ;;
    pacman)           java_package="jdk21-openjdk" ;;
    apk)
        base_packages+=(bash gcompat libstdc++)
        java_package="openjdk21-jdk"
        ;;
esac

refresh_package_index() {
    log "Refreshing $package_manager package metadata..."
    case "$package_manager" in
        apt)     run_privileged apt-get update ;;
        dnf)     run_privileged dnf makecache ;;
        yum)     run_privileged yum makecache ;;
        zypper)  run_privileged zypper --non-interactive refresh ;;
        apk)     run_privileged apk update ;;
        pacman)
            warn "Arch Linux requires a full system upgrade to avoid partial-upgrade states."
            run_privileged pacman -Syu --noconfirm
            ;;
    esac
}

install_system_packages() {
    local packages=("$@")
    ((${#packages[@]})) || return 0
    case "$package_manager" in
        apt)     run_privileged apt-get install -y --no-install-recommends "${packages[@]}" ;;
        dnf)     run_privileged dnf install -y "${packages[@]}" ;;
        yum)     run_privileged yum install -y "${packages[@]}" ;;
        pacman)  run_privileged pacman -S --needed --noconfirm "${packages[@]}" ;;
        zypper)  run_privileged zypper --non-interactive install --no-recommends "${packages[@]}" ;;
        apk)     run_privileged apk add --no-cache "${packages[@]}" ;;
    esac
}

# =============================================================================
# Step 1: System packages and JDK
# =============================================================================

# Searches JAVA_HOME, PATH, and well-known install locations for a JDK
# matching $java_version. Prints its home directory on stdout if found.
find_jdk_21() {
    local candidate java_bin version
    local candidates=()

    if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" && -x "$JAVA_HOME/bin/javac" ]]; then
        candidates+=("$JAVA_HOME/bin/javac")
    fi
    command_exists javac && candidates+=("$(command -v javac)")
    for candidate in "$jdk_dir/bin/javac" /usr/lib/jvm/*/bin/javac /usr/lib64/jvm/*/bin/javac; do
        [[ -x "$candidate" ]] && candidates+=("$candidate")
    done

    for candidate in "${candidates[@]}"; do
        java_bin="${candidate%/javac}/java"
        [[ -x "$java_bin" ]] || continue
        version="$("$java_bin" -version 2>&1 | sed -nE '1s/.*version "?([0-9]+).*/\1/p')"
        if [[ "$version" == "$java_version" ]]; then
            printf '%s\n' "${candidate%/bin/javac}"
            return 0
        fi
    done
    return 1
}

# Downloads a checksum-verified Eclipse Temurin JDK into $jdk_dir and sets
# java_home to it.
install_temurin_jdk() {
    [[ "$os_id" != "alpine" ]] || fail "JDK 21 could not be located. Install Alpine's openjdk21-jdk package and rerun the installer."

    local adoptium_arch
    case "$architecture" in
        x86_64|amd64)  adoptium_arch="x64" ;;
        aarch64|arm64) adoptium_arch="aarch64" ;;
        *) fail "No managed JDK 21 build is configured for architecture $architecture, and the distribution JDK was not found." ;;
    esac

    [[ ! -e "$jdk_dir" ]] || fail "An invalid managed JDK directory already exists at $jdk_dir. Remove it and rerun the installer."

    local jdk_url="https://api.adoptium.net/v3/binary/latest/$java_version/ga/linux/$adoptium_arch/jdk/hotspot/normal/eclipse"
    local checksum_url="https://api.adoptium.net/v3/checksum/latest/$java_version/ga/linux/$adoptium_arch/jdk/hotspot/normal/eclipse"

    local checksum_file="$temp_dir/temurin-jdk.sha256"
    download_file "$checksum_url" "$checksum_file"
    local expected_checksum
    expected_checksum="$(tr -d '[:space:]' < "$checksum_file")"
    [[ "$expected_checksum" =~ ^[[:xdigit:]]{64}$ ]] || fail "Could not retrieve a valid Temurin JDK checksum."

    local extract_dir
    extract_dir="$(fetch_and_extract_archive "$jdk_url" "$expected_checksum" temurin-jdk tar.gz 1)"
    [[ -x "$extract_dir/bin/java" && -x "$extract_dir/bin/javac" ]] || fail "Downloaded Temurin archive does not contain a complete JDK."

    mkdir -p "$(dirname "$jdk_dir")"
    mv "$extract_dir" "$jdk_dir"
    java_home="$jdk_dir"
    success "Temurin JDK $java_version installed at $java_home."
}

install_jdk() {
    banner "[1/6] SYSTEM PACKAGES AND JDK $java_version"
    refresh_package_index
    install_system_packages "${base_packages[@]}"

    # Prefer the distribution package. If an older release does not provide
    # JDK 21, fall back to a checksum-verified Temurin archive in the project data.
    if ! install_system_packages "$java_package"; then
        warn "$java_package is unavailable from the configured repositories; provisioning Temurin JDK $java_version."
    fi

    java_home="$(find_jdk_21)" || install_temurin_jdk
    export JAVA_HOME="$java_home"
    export PATH="$JAVA_HOME/bin:$PATH"
    java -version
    javac -version
    success "JDK $java_version selected from $JAVA_HOME."
}

# =============================================================================
# Step 2: Python runtime and system-wide editable installation
# =============================================================================

# Prints the path of an existing Python >= $python_version, if one is on PATH.
find_compatible_python() {
    local candidate
    for candidate in python3.14 python3 python; do
        command_exists "$candidate" || continue
        if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 14) else 1)' 2>/dev/null; then
            command -v "$candidate"
            return 0
        fi
    done
    return 1
}

# Bootstraps a temporary copy of uv (discarded at exit; not a runtime
# dependency) and prints its path.
bootstrap_uv() {
    local uv_installer="$temp_dir/uv-install.sh"
    download_file "https://astral.sh/uv/install.sh" "$uv_installer"
    local uv_dir="$temp_dir/uv-bin"
    mkdir -p "$uv_dir"
    UV_UNMANAGED_INSTALL="$uv_dir" sh "$uv_installer" >&2
    local uv_bin="$uv_dir/uv"
    [[ -x "$uv_bin" ]] || fail "Could not bootstrap the temporary uv installer."
    printf '%s\n' "$uv_bin"
}

# Installs pip into $python_bin and then installs Terasploit editable into it,
# running through $privilege if the interpreter's directories aren't writable.
install_terasploit_into_python() {
    local uv_bin="$1"

    python_scripts="$($python_bin -c 'import sysconfig; print(sysconfig.get_path("scripts"))')"
    local python_site externally_managed
    python_site="$($python_bin -c 'import sysconfig; print(sysconfig.get_path("purelib"))')"
    externally_managed="$($python_bin -c 'import sysconfig; from pathlib import Path; print(Path(sysconfig.get_path("stdlib")) / "EXTERNALLY-MANAGED")')"

    local pip_privilege=()
    if ((EUID != 0)) && { [[ ! -w "$python_scripts" ]] || [[ ! -w "$python_site" ]]; }; then
        pip_privilege=("${privilege[@]}")
        log "System Python directories require elevated permissions; pip will run through ${privilege[0]}."
    fi

    local uv_pip_args=(pip install --python "$python_bin")
    local pip_args=(install --editable "$root_dir")
    if [[ -f "$externally_managed" ]]; then
        uv_pip_args+=(--break-system-packages)
        pip_args+=(--break-system-packages)
        warn "The selected Python is externally managed; using pip's explicit --break-system-packages override for this system installation."
    fi

    log "Preparing pip for $python_bin..."
    if ((${#pip_privilege[@]})); then
        "${pip_privilege[@]}" "$uv_bin" "${uv_pip_args[@]}" pip
    else
        "$uv_bin" "${uv_pip_args[@]}" pip
    fi

    log "Installing Terasploit and its declared dependencies with pip..."
    if ((${#pip_privilege[@]})); then
        "${pip_privilege[@]}" "$python_bin" -m pip "${pip_args[@]}"
    else
        "$python_bin" -m pip "${pip_args[@]}"
    fi
}

install_python() {
    banner "[2/6] PYTHON $python_version+ AND SYSTEM INSTALLATION"

    if python_bin="$(find_compatible_python)"; then
        success "Using existing Python: $python_bin ($("$python_bin" --version 2>&1))."
    else
        log "Python $python_version+ was not found; provisioning a managed CPython runtime."
    fi

    local uv_bin
    uv_bin="$(bootstrap_uv)"

    if [[ -z "$python_bin" ]]; then
        mkdir -p "$python_install_dir"
        UV_PYTHON_INSTALL_DIR="$python_install_dir" "$uv_bin" python install "$python_version"
        python_bin="$(UV_PYTHON_INSTALL_DIR="$python_install_dir" "$uv_bin" python find "$python_version" --managed-python)"
    fi

    [[ -x "$python_bin" ]] || fail "Python interpreter not found: $python_bin"
    "$python_bin" -c 'import sys; print("Python:", sys.version.split()[0]); raise SystemExit(0 if sys.version_info >= (3, 14) else 1)' ||
        fail "Terasploit requires Python 3.14 or newer."

    install_terasploit_into_python "$uv_bin"

    [[ -d "$python_scripts" ]] || fail "Python script directory does not exist: $python_scripts"
    export PATH="$python_scripts:$PATH"
    "$python_bin" -c 'import impacket, paramiko; from terasploit.console.tsf import main as console_main; from libs.terax.generator import main as terax_main; print("Python dependencies and framework entry points verified")'
    command_exists teraconsole || fail "teraconsole was not installed into PATH. Expected script directory: $python_scripts"
    command_exists terax || fail "terax was not installed into PATH. Expected script directory: $python_scripts"
    success "System-wide editable installation ready: $python_bin"
}

# =============================================================================
# Step 3: Android SDK
# =============================================================================

install_android_cmdline_tools() {
    [[ -x "$android_tools/bin/sdkmanager" ]] && { skip "Android command-line tools already installed."; return; }
    [[ ! -e "$android_tools" ]] || fail "An incomplete Android command-line-tools directory exists at $android_tools. Remove it and rerun the installer."

    local url="https://dl.google.com/android/repository/commandlinetools-linux-${android_tools_version}_latest.zip"
    local extract_dir
    extract_dir="$(fetch_and_extract_archive "$url" "$android_tools_checksum" commandlinetools zip)"
    [[ -x "$extract_dir/cmdline-tools/bin/sdkmanager" ]] || fail "Android command-line-tools archive has an unexpected layout."

    mkdir -p "$(dirname "$android_tools")"
    mv "$extract_dir/cmdline-tools" "$android_tools"
    success "Android command-line tools installed."
}

install_android_sdk_components() {
    local sdkmanager_bin="$android_tools/bin/sdkmanager"
    local sdk_list="$temp_dir/sdk-installed.txt"
    "$sdkmanager_bin" --sdk_root="$ANDROID_HOME" --list_installed > "$sdk_list"

    local sdk_components=(
        "platform-tools"
        "platforms;android-$android_api"
        "build-tools;$build_tools_version"
    )
    local missing_components=()
    for component in "${sdk_components[@]}"; do
        if grep -Fq "$component" "$sdk_list"; then
            skip "$component already installed."
        else
            missing_components+=("$component")
        fi
    done
    ((${#missing_components[@]})) && "$sdkmanager_bin" --sdk_root="$ANDROID_HOME" "${missing_components[@]}"

    log "Accepting Android SDK licenses..."
    # sdkmanager may finish reading before `yes` does, causing `yes` to receive
    # SIGPIPE (141). That is expected; only sdkmanager's status matters.
    trap - ERR
    set +e
    yes | "$sdkmanager_bin" --sdk_root="$ANDROID_HOME" --licenses >/dev/null
    local license_status=${PIPESTATUS[1]}
    set -e
    trap 'on_error "$LINENO"' ERR
    ((license_status == 0)) || fail "Android SDK license acceptance failed."
}

install_android_sdk() {
    banner "[3/6] ANDROID SDK"

    # Google's pinned Linux command-line-tools package is x86_64-only.
    if [[ "$architecture" != "x86_64" && "$architecture" != "amd64" ]]; then
        warn "Google's pinned Linux command-line-tools package is x86_64-only. Skipping Android SDK provisioning on $architecture; the rest of Terasploit will still be installed."
        return
    fi

    mkdir -p "$android_home"
    [[ -w "$android_home" ]] || fail "Android SDK directory is not writable: $android_home"

    install_android_cmdline_tools

    export ANDROID_HOME="$android_home"
    export ANDROID_SDK_ROOT="$android_home"
    export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"

    install_android_sdk_components

    "$ANDROID_HOME/platform-tools/adb" version >/dev/null
    android_available=1
    success "Android SDK components verified at $ANDROID_HOME."
}

# =============================================================================
# Step 4: Gradle
# =============================================================================

gradle_is_valid() {
    [[ -x "$gradle_home/bin/gradle" ]] || return 1
    JAVA_HOME="$JAVA_HOME" PATH="$JAVA_HOME/bin:$PATH" \
        "$gradle_home/bin/gradle" --version 2>/dev/null | grep -Eq "^Gradle $gradle_version$"
}

install_gradle() {
    banner "[4/6] GRADLE $gradle_version"

    if gradle_is_valid; then
        skip "Gradle $gradle_version already installed."
        return
    fi
    [[ ! -e "$gradle_home" ]] || fail "An invalid Gradle installation already exists at $gradle_home. Remove it and rerun the installer."

    # Gradle's distribution doesn't publish a checksum we pin here, so the
    # subsequent `gradle_is_valid` check is what guards against a bad download.
    local url="https://services.gradle.org/distributions/gradle-$gradle_version-bin.zip"
    local archive="$temp_dir/gradle-bin.zip"
    local extract_dir="$temp_dir/gradle-extract"
    download_file "$url" "$archive"
    mkdir -p "$gradle_dir" "$extract_dir"
    unzip -q "$archive" -d "$extract_dir"
    [[ -x "$extract_dir/gradle-$gradle_version/bin/gradle" ]] || fail "Invalid Gradle distribution archive."

    mv "$extract_dir/gradle-$gradle_version" "$gradle_home"
    gradle_is_valid || fail "Gradle $gradle_version installation verification failed."
    success "Gradle $gradle_version installed."
}

# =============================================================================
# Step 5: Shell profile configuration
# =============================================================================

configure_profile() {
    local profile="$1" temp_profile
    [[ -f "$profile" ]] || touch "$profile"
    temp_profile="$(mktemp "${profile}.terasploit.XXXXXX")"

    # Strip any block this installer previously wrote (current or legacy
    # format) before appending a fresh one.
    awk '
        $0 == "# >>> Terasploit environment >>>" { skip_block = 1; next }
        $0 == "# <<< Terasploit environment <<<" { skip_block = 0; next }
        $0 == "# Terasploit Android SDK" { skip_legacy = 1; next }
        skip_legacy && /^$/ { skip_legacy = 0; next }
        !skip_block && !skip_legacy { print }
    ' "$profile" > "$temp_profile"

    {
        printf '\n# >>> Terasploit environment >>>\n'
        printf 'export JAVA_HOME=%q\n' "$JAVA_HOME"
        if ((android_available)); then
            printf 'export ANDROID_HOME=%q\n' "$android_home"
            printf 'export ANDROID_SDK_ROOT="$ANDROID_HOME"\n'
        fi
        printf 'export GRADLE_HOME=%q\n' "$gradle_home"
        if ((android_available)); then
            printf 'export PATH=%q:"$JAVA_HOME/bin:$GRADLE_HOME/bin:$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"\n' "$python_scripts"
        else
            printf 'export PATH=%q:"$JAVA_HOME/bin:$GRADLE_HOME/bin:$PATH"\n' "$python_scripts"
        fi
        printf '# <<< Terasploit environment <<<\n'
    } >> "$temp_profile"

    cat "$temp_profile" > "$profile"
    rm -f "$temp_profile"
    success "Updated $profile."
}

configure_shell_profiles() {
    banner "[5/6] ENVIRONMENT CONFIGURATION"
    local profile
    for profile in "$HOME/.profile" "$HOME/.bashrc" "$HOME/.zshrc"; do
        configure_profile "$profile"
    done
}

# =============================================================================
# Step 6: Final verification and summary
# =============================================================================

verify_installation() {
    banner "[6/6] INSTALLATION VERIFICATION"

    "$python_bin" --version
    command_exists teraconsole || fail "teraconsole entry point was not installed."
    command_exists terax || fail "terax entry point was not installed."
    java -version
    javac -version

    # Terasm (libs/terasm/assembler.py) shells out to NASM and LLVM MC at
    # runtime; neither is a Python dependency, so verify the system toolchain landed.
    command_exists nasm || warn "nasm was not found on PATH; x86/x64 NASM-backed payload modules will fail to assemble."
    command_exists llvm-mc || compgen -c | grep -q '^llvm-mc-[0-9]\+$' ||
        warn "llvm-mc was not found on PATH; LLVM MC-backed payload modules (ARM, AArch64, etc.) will fail to assemble."

    "$gradle_home/bin/gradle" --version | sed -n '1,5p'

    if ((android_available)) && [[ -x "$android_home/platform-tools/adb" ]]; then
        "$android_home/platform-tools/adb" version | head -n 1
    else
        warn "Android SDK was not installed on this architecture."
    fi
}

print_summary() {
    printf '\n%bPython runtime:%b    %s\n' "$cyan" "$reset" "$python_bin"
    printf '%bPython scripts:%b    %s\n' "$cyan" "$reset" "$python_scripts"
    printf '%bJava JDK:%b         %s\n' "$cyan" "$reset" "$JAVA_HOME"
    printf '%bAndroid SDK:%b      %s\n' "$cyan" "$reset" "$android_home"
    printf '%bGradle:%b           %s\n' "$cyan" "$reset" "$gradle_home"
    printf '\n%b%s%b\n' "$green$bold" "Terasploit dependencies are ready!" "$reset"
    printf '\nLaunch the framework with:\n  teraconsole\n\n'
    printf 'Launch Terax with:\n  terax\n\n'
}

# =============================================================================
# Main
# =============================================================================

main() {
    banner "========================================
       TERASPLOIT DEPENDENCY SETUP
========================================"
    log "Framework: $root_dir"
    log "Distribution: ${PRETTY_NAME:-$os_id} ($os_id)"
    log "Architecture: $architecture"
    log "Package manager: $package_manager"

    install_jdk
    install_python
    install_android_sdk
    install_gradle
    configure_shell_profiles
    verify_installation
    print_summary
}

main