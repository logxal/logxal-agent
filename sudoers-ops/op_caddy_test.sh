#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: caddy validate
# ==============================================================================
set -euo pipefail

# Escape logxal-agent.service's ProtectSystem=strict mount namespace so caddy validate
# can read host config/TLS files without false RO errors.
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

if ! command -v caddy &>/dev/null; then
    echo "Error: caddy binary not found" >&2
    exit 1
fi

HAS_SITE_CONFIGS=0
if [[ -d /etc/caddy/sites ]] && compgen -G "/etc/caddy/sites/*.caddy" >/dev/null 2>&1; then
    HAS_SITE_CONFIGS=1
fi

if [[ -f /etc/caddy/Caddyfile ]]; then
    if [[ "$HAS_SITE_CONFIGS" -eq 1 ]] && ! grep -Eq '^[[:space:]]*import[[:space:]]+(/etc/caddy/sites/\*|sites/\*)' /etc/caddy/Caddyfile 2>/dev/null; then
        TMP_CADDYFILE="$(mktemp "${TMPDIR:-/tmp}/logxal-caddy-validate.XXXXXX")"
        trap 'rm -f "$TMP_CADDYFILE"' EXIT
        cat /etc/caddy/Caddyfile > "$TMP_CADDYFILE"
        printf '\nimport /etc/caddy/sites/*\n' >> "$TMP_CADDYFILE"
        caddy validate --config "$TMP_CADDYFILE" --adapter caddyfile
        exit $?
    fi
    exec caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
elif [[ "$HAS_SITE_CONFIGS" -eq 1 ]]; then
    TMP_CADDYFILE="$(mktemp "${TMPDIR:-/tmp}/logxal-caddy-validate.XXXXXX")"
    trap 'rm -f "$TMP_CADDYFILE"' EXIT
    printf 'import /etc/caddy/sites/*\n' > "$TMP_CADDYFILE"
    caddy validate --config "$TMP_CADDYFILE" --adapter caddyfile
    exit $?
fi

exec caddy version
