#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: nginx -t
# ==============================================================================
set -euo pipefail

# Escape logxal-agent.service's ProtectSystem=strict mount namespace so nginx -t
# can open host log paths (e.g., /var/log/nginx/error.log) without false RO errors.
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=64M --property=TasksMax=16 \
            --property=TimeoutStartSec=15s --property=TimeoutStopSec=10s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@" </dev/null
    fi
fi

if command -v /usr/sbin/nginx &>/dev/null; then
    exec /usr/sbin/nginx -t
elif command -v /usr/bin/nginx &>/dev/null; then
    exec /usr/bin/nginx -t
elif command -v nginx &>/dev/null; then
    exec nginx -t
else
    echo "Error: nginx binary not found" >&2
    exit 1
fi
