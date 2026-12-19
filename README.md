# Terasploit - Exploitation Framework for Red Team Operations

> [!WARNING]
> Terasploit is intended exclusively for authorized security testing and educational research.
> Use against systems you do not own or lack explicit written permission to test is illegal and unethical.
> The authors accept no liability for misuse.

## Requirements

**Python 3.14 or newer**

The installer automatically provisions a compatible CPython runtime when the system does not already provide Python 3.14+. It installs Terasploit in editable mode into the selected interpreter using `pip install -e .`, including the dependencies declared in `pyproject.toml` (`impacket` and `paramiko`). The `teraconsole` and `terax` commands are installed into that interpreter's scripts directory.

### Supported Linux distributions

The dependency installer supports these package-manager families:

| Distribution family | Package manager |
|---|---|
| Debian, Ubuntu, Kali, Linux Mint, Pop!_OS | `apt` |
| Fedora, current RHEL-compatible distributions | `dnf` |
| Older RHEL/CentOS distributions | `yum` |
| Arch Linux and derivatives | `pacman` |
| openSUSE and SUSE Linux Enterprise | `zypper` |
| Alpine Linux | `apk` |

The single Bash installer detects the available package manager and installs the corresponding system packages. Bash must already be installed before running it; on minimal systems such as Alpine, install the `bash` package first. Package availability still depends on the enabled repositories and the release of the distribution. On Arch Linux, the installer performs a full `pacman -Syu` upgrade before installing packages to avoid unsupported partial-upgrade states.

### Installed build tools

The full installation provisions:

- Python 3.14+ with a system-wide editable Terasploit installation.
- `impacket` and `paramiko` from the project metadata.
- JDK 21 (from the distribution package or a checksum-verified Eclipse Temurin archive when the repository does not provide it).
- Android command-line tools, platform-tools, Android API 35, and Build Tools 35.0.0.
- Gradle 8.9 under `data/gradle/`.

Android's pinned Linux command-line-tools distribution is currently x86_64-only. On other Linux architectures, the installer completes the framework and Java/Python setup but skips Android SDK provisioning with a warning.

The installer uses `uv` temporarily to provision Python and bootstrap pip. The temporary installer is removed when setup finishes; `uv` is not a Terasploit runtime dependency. On distributions that mark their Python installation as externally managed (PEP 668), the installer explicitly passes pip's `--break-system-packages` option because a system-wide editable installation is intentional.

## Installation

The installer is a single Bash script at `scripts/install-dependencies.sh`. Bash must be available before running it; on minimal distributions such as Alpine, install the `bash` package first. The installer itself detects the available package manager and handles the remaining system setup.

### Standard Installation

```bash
# Clone the repository
git clone https://github.com/rupture9/terasploit.git
cd terasploit

# Install the full toolchain and system-wide editable Python package
./scripts/install-dependencies.sh

# Start a new shell (or load the environment configuration)
source ~/.profile

# Launch Terasploit
teraconsole
```

### Export the Intelligence Database

The intelligence database stores workspace data, hosts, services, findings, and credentials. Export a consistent SQLite snapshot into the current working directory with:

```bash
./resetdb
```

Run the root-level `./resetdb` command from the directory where the operator wants to keep the extracted database. It writes `./terasploit.db`, verifies the SQLite backup, and then removes the original database and its WAL/SHM sidecars from `data/`. Terasploit creates a new empty database on its next launch. Existing exports are never overwritten unless `--force` is supplied. The script uses SQLite's online backup API and requests `sudo` or `doas` only when permissions require it. Close Terasploit before running the command.

The module metadata database (`data/modules.db`) is a generated module index and is not included in this operator-data export.

### Launch Terax

```bash
terax
```

### Docker Installation

```bash
# Clone the repository
git clone https://github.com/rupture9/terasploit.git
cd terasploit

# Build the image (e.g. linux/amd64)
docker build --platform linux/amd64 -t terasploit .
```

**Set up aliases (choose your shell):**

Bash:

```bash
echo "alias docker-teraconsole='docker run --rm -it terasploit'" >> ~/.bashrc
echo "alias docker-terax='docker run --rm -it terasploit python3 terax'" >> ~/.bashrc
source ~/.bashrc
```

Zsh:

```bash
echo "alias docker-teraconsole='docker run --rm -it terasploit'" >> ~/.zshrc
echo "alias docker-terax='docker run --rm -it terasploit python3 terax'" >> ~/.zshrc
source ~/.zshrc
```

**Launch Terasploit:**

```bash
docker-teraconsole
```

**Or launch Terax:**

```bash
docker-terax
```

## Update

Terasploit is under active development. It is recommended to update regularly.

```bash
# Navigate to the repository
cd terasploit

# Pull the latest changes
git pull

# Update the editable installation and dependencies if necessary
./scripts/install-dependencies.sh
```

## License

Terasploit is distributed under the BSD 3-Clause License; the standalone
license text is in [`COPYING`](COPYING). Terasploit also incorporates and
ports third-party components (primarily from the Metasploit Framework, plus
a bundled Gradle distribution) under their own licenses. The full per-file
inventory, copyright holders, and license texts are recorded in
[`LICENSE`](LICENSE), using the Debian machine-readable copyright format
(https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/).

---

<div align="center">
<sub>Built with Python · BSD-3-Clause · <a href="https://github.com/rupture9/terasploit">github.com/rupture9/terasploit</a></sub>
</div>