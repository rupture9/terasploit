#!/usr/bin/env bash
# ProFTPD 1.3.0 lab setup script (Debian 3.1 / Sarge base)

set -e

WORKDIR="$HOME/proftpd-lab"
TARBALL="proftpd-1.3.0.tar.gz"

mkdir -p "$WORKDIR"
cd "$WORKDIR"

echo "[*] Downloading ProFTPD 1.3.0 source..."
wget -q "http://archive.debian.org/debian/pool/main/p/proftpd-dfsg/proftpd-dfsg_1.3.0.orig.tar.gz" \
    -O "$TARBALL"

echo "[*] Writing Dockerfile..."
cat > Dockerfile <<'EOF'
FROM debian:jessie

RUN echo "deb http://archive.debian.org/debian jessie main contrib" > /etc/apt/sources.list && \
    echo "deb http://archive.debian.org/debian-security jessie/updates main contrib" >> /etc/apt/sources.list && \
    apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get -o Acquire::Check-Valid-Until=false install -y --allow-unauthenticated \
        gcc \
        g++ \
        make \
        gzip \
        file \
        libssl-dev \
        --no-install-recommends

WORKDIR /tmp

COPY proftpd-1.3.0.tar.gz .

RUN tar -xzf proftpd-1.3.0.tar.gz && \
    cd proftpd-dfsg-1.3.0 && \
    ./configure --prefix=/usr/local --disable-cap && \
    make && \
    make install

EXPOSE 21

CMD ["/usr/local/sbin/proftpd", "--nodaemon"]
EOF

echo "[*] Building Docker image..."
docker build -t proftpd-130-lab .

echo "[*] Starting container..."
docker run -d --name proftpd-130-lab -p 21:21 proftpd-130-lab

echo "[*] Verifying banner..."
sleep 2
nc -w 3 localhost 21 || true

echo "[+] Done. ProFTPD 1.3.0 lab is running on localhost:21"