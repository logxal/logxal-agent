#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: systemctl reload caddy
# ==============================================================================
set -euo pipefail
umask 0022

if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=MemoryMax=512M --property=MemorySwapMax=128M \
            --property=CPUQuota=80% --property=TasksMax=128 \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@"
    fi
fi

# 1. Verify Caddy is installed (never run package-manager installs inside a reload hook)
if ! command -v caddy &>/dev/null && ! /bin/systemctl list-unit-files caddy.service 2>/dev/null | grep -q caddy; then
    echo "Error: caddy.service is not installed on this VPS host." >&2
    exit 5
fi

# 2. Ensure /etc/caddy/sites exists
mkdir -p /etc/caddy/sites 2>/dev/null || true

# 3. Ensure Caddyfile contains an active (uncommented) import of /etc/caddy/sites/*
if [ -f /etc/caddy/Caddyfile ]; then
    if ! grep -Eq '^[[:space:]]*import[[:space:]]+(/etc/caddy/sites/\*|sites/\*)' /etc/caddy/Caddyfile 2>/dev/null; then
        echo "" >> /etc/caddy/Caddyfile 2>/dev/null || true
        echo "import /etc/caddy/sites/*" >> /etc/caddy/Caddyfile 2>/dev/null || true
    fi
elif [ -d /etc/caddy ]; then
    echo "import /etc/caddy/sites/*" > /etc/caddy/Caddyfile 2>/dev/null || true
fi

# 4. Reload or start Caddy service
if /bin/systemctl is-active --quiet caddy 2>/dev/null; then
    exec /bin/systemctl reload caddy
elif /bin/systemctl list-unit-files caddy.service 2>/dev/null | grep -q caddy; then
    /bin/systemctl daemon-reload 2>/dev/null || true
    /bin/systemctl enable caddy 2>/dev/null || true
    exec /bin/systemctl restart caddy
elif command -v caddy &>/dev/null; then
    exec caddy reload 2>/dev/null || exec /bin/systemctl restart caddy
else
    echo "Error: caddy.service is not installed on this VPS host." >&2
    exit 5
fi
