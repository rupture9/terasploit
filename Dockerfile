FROM python:3.14-slim

LABEL maintainer="rupture9.org@gmail.com" \
      description="Terasploit Framework"

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libssl-dev \
    libffi-dev \
    nasm \
    llvm \
    binutils \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/terasploit

COPY . .

RUN pip install --no-cache-dir impacket paramiko \
    && chmod +x teraconsole terax

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

CMD ["python3", "teraconsole"]
