#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Install Certbot (ACME TLS client)
# Confinement: Zero caller arguments
# ==============================================================================
set -euo pipefail
umask 0022

for p in /usr/bin/certbot /snap/bin/certbot /usr/local/bin/certbot; do
    if [[ -x "$p" ]]; then
        exit 0
    fi
done

if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=MemoryMax=512M --property=MemorySwapMax=128M \
            --property=CPUQuota=80% --property=TasksMax=128 \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH"
    fi
fi

if command -v apt-get &>/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >&2
    exec apt-get install -y -qq certbot >&2
fi

echo "Error: certbot is not installed and automatic installation is only supported via apt-get" >&2
exit 1
