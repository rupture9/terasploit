# Terasploit - Exploitation Framework for Red Team Operations

> [!WARNING]
> Terasploit is intended exclusively for authorized security testing and educational research.
> Use against systems you do not own or lack explicit written permission to test is illegal and unethical.
> The authors accept no liability for misuse.

## Requirements

**Python 3.14+ (Recommended)**

### Dependencies

Terasploit includes an automated dependency installer for Debian-based distributions, including Debian and Kali Linux.

```bash
# Update package repositories
sudo apt update

# Install all Terasploit dependencies
./scripts/install-dependencies.sh
```

## Installation

### Standard Installation

```bash
# Clone the repository
git clone https://github.com/rupture9/terasploit.git
cd terasploit

# Run the dependency installer
./scripts/install-dependencies.sh

# Launch Terasploit
./teraconsole
```

### System Installation

```bash
# Clone the repository
git clone https://github.com/rupture9/terasploit.git
cd terasploit

# Run the dependency installer
./scripts/install-dependencies.sh

# Install via pip
python3 -m pip install -e . --break-system-packages

# Run Terasploit
teraconsole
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

# Update dependencies if necessary
./scripts/install-dependencies.sh
```

---

<div align="center">
<sub>Built with Python · BSD-3-Clause · <a href="https://github.com/rupture9/terasploit">github.com/rupture9/terasploit</a></sub>
</div>