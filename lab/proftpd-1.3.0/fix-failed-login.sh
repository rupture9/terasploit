
#!/usr/bin/env bash

set -Eeuo pipefail

container="${1:-proftpd-130-lab}"
config="/usr/local/etc/proftpd.conf"
passive_start=49152
passive_end=49200

timestamp=$(date +%Y%m%d-%H%M%S)
backup_container="${container}-backup-${timestamp}"
backup_image="${container}:backup-${timestamp}"

if ! command -v docker >/dev/null 2>&1; then
    echo "[!] Docker is not installed."
    exit 1
fi

if ! command -v curl >/dev/null 2>&1; then
    echo "[!] curl is not installed."
    exit 1
fi

if ! docker inspect "$container" >/dev/null 2>&1; then
    echo "[!] Container not found: $container"
    exit 1
fi

if [[ "$(docker inspect -f '{{.State.Running}}' "$container")" != "true" ]]; then
    echo "[!] Container is not running: $container"
    exit 1
fi

echo "[*] Inspecting Docker configuration..."

docker inspect "$container" | python3 -c '
import json
import sys

data = json.load(sys.stdin)[0]

if data.get("Mounts"):
    print("[!] Container has mounted volumes.")
    print("[!] This script expects the mount-free container configuration.")
    sys.exit(1)

if data["HostConfig"].get("NetworkMode") != "bridge":
    print("[!] Unexpected network mode.")
    sys.exit(1)

print("[+] No mounts detected.")
print("[+] Bridge network confirmed.")
'

echo
echo "[*] Repairing anonymous FTP configuration: $container"

docker exec -i "$container" sh -s <<'CONTAINER_SCRIPT'
set -eu

config="/usr/local/etc/proftpd.conf"

if [ ! -f "$config" ]; then
    echo "[!] ProFTPD configuration not found: $config"
    exit 1
fi

# Create the FTP group if missing.
if ! getent group ftp >/dev/null 2>&1; then
    echo "[*] Creating ftp group..."
    addgroup --system ftp
fi

# Create the FTP account if missing.
if ! getent passwd ftp >/dev/null 2>&1; then
    echo "[*] Creating ftp user..."
    adduser --system \
        --ingroup ftp \
        --home /home/ftp \
        --no-create-home \
        --shell /bin/false \
        --disabled-login \
        ftp
fi

# Prepare the anonymous FTP directory.
mkdir -p /home/ftp
chown root:root /home/ftp
chmod 755 /home/ftp

# Back up the original configuration once.
if [ ! -f "${config}.bak" ]; then
    cp -p "$config" "${config}.bak"
    echo "[+] Configuration backup created."
fi

# Remove duplicate directives and insert them at server scope.
tmp="${config}.tmp"

awk '
BEGIN {
    inserted = 0
}

tolower($0) ~ /^[[:space:]]*(requirevalidshell|passiveports|masqueradeaddress)[[:space:]]+/ {
    next
}

!inserted && tolower($0) ~ /^[[:space:]]*<anonymous([[:space:]>])/ {
    print "RequireValidShell off"
    print "PassivePorts 49152 49200"
    print "MasqueradeAddress 127.0.0.1"
    print ""
    inserted = 1
}

{
    print
}

END {
    if (!inserted) {
        print ""
        print "RequireValidShell off"
        print "PassivePorts 49152 49200"
        print "MasqueradeAddress 127.0.0.1"
    }
}
' "$config" > "$tmp"

mv "$tmp" "$config"

# Remove ftp from the deny list if present.
if [ -f /etc/ftpusers ] && grep -qx 'ftp' /etc/ftpusers; then
    if [ ! -f /etc/ftpusers.bak ]; then
        cp -p /etc/ftpusers /etc/ftpusers.bak
    fi

    sed -i '/^ftp$/d' /etc/ftpusers
    echo "[+] Removed ftp from /etc/ftpusers."
fi

echo
echo "[*] FTP account:"
getent passwd ftp

echo
echo "[*] Updated ProFTPD directives:"
grep -niE \
    'RequireValidShell|PassivePorts|MasqueradeAddress' \
    "$config"

CONTAINER_SCRIPT

echo
echo "[+] ProFTPD configuration repaired."

echo
echo "[*] Creating backup image..."

docker commit "$container" "$backup_image" >/dev/null

echo "[+] Backup image: $backup_image"

echo
echo "[*] Stopping original container..."

docker stop "$container" >/dev/null

echo "[*] Preserving original container as: $backup_container"

docker rename "$container" "$backup_container"

echo
echo "[*] Recreating container with passive FTP ports..."

if ! docker run -d \
    --name "$container" \
    --network bridge \
    -p 21:21 \
    -p "${passive_start}-${passive_end}:${passive_start}-${passive_end}" \
    "$backup_image" \
    /usr/local/sbin/proftpd --nodaemon >/dev/null; then

    echo "[!] Container recreation failed."
    echo "[*] Restoring original container..."

    docker rm -f "$container" >/dev/null 2>&1 || true
    docker rename "$backup_container" "$container"
    docker start "$container" >/dev/null

    echo "[+] Original container restored."
    exit 1
fi

echo "[+] Container recreated successfully."

echo
echo "[*] Verifying Docker port mappings..."

docker port "$container"

echo
echo "[*] Waiting for FTP service..."

for attempt in {1..10}; do
    if curl --silent --fail \
        --user anonymous:test@example.com \
        ftp://127.0.0.1/ \
        --list-only >/dev/null 2>&1; then
        break
    fi

    sleep 1
done

echo
echo "[*] Testing anonymous FTP directory listing..."

if curl --fail --show-error \
    --user anonymous:test@example.com \
    --list-only \
    ftp://127.0.0.1/; then

    echo
    echo "[+] Anonymous FTP authentication succeeded."
    echo "[+] Passive FTP data connection succeeded."
else
    echo
    echo "[!] FTP test failed."
    echo "[*] Recent container logs:"
    docker logs --tail 40 "$container" 2>&1
    echo
    echo "[!] Original container is preserved as: $backup_container"
    exit 1
fi

echo
echo "[+] FTP repair completed successfully."
echo
echo "Container:       $container"
echo "Backup:          $backup_container"
echo "Backup image:    $backup_image"
echo "Control port:    21"
echo "Passive ports:   ${passive_start}-${passive_end}"
