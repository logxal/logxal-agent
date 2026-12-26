#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: systemctl restart caddy
# ==============================================================================
set -euo pipefail
umask 0022

SYSTEMCTL_BIN=""
if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_SYSTEMCTL_BIN:-}" && -x "${LOGXAL_TEST_SYSTEMCTL_BIN}" ]]; then
    SYSTEMCTL_BIN="$LOGXAL_TEST_SYSTEMCTL_BIN"
else
    for _cand in /usr/bin/systemctl /bin/systemctl; do
        if [[ -x "$_cand" ]]; then
            SYSTEMCTL_BIN="$_cand"
            break
        fi
    done
fi
CADDY_BIN=""
for _cand in /usr/bin/caddy /usr/local/bin/caddy /bin/caddy; do
    if [[ -x "$_cand" ]]; then
        CADDY_BIN="$_cand"
        break
    fi
done

if [[ -n "$SYSTEMCTL_BIN" ]] && "$SYSTEMCTL_BIN" is-active --quiet caddy 2>/dev/null; then
    exec "$SYSTEMCTL_BIN" restart caddy
elif [[ -n "$SYSTEMCTL_BIN" ]] && "$SYSTEMCTL_BIN" list-unit-files caddy.service 2>/dev/null | grep -q caddy; then
    "$SYSTEMCTL_BIN" enable caddy 2>/dev/null || true
    exec "$SYSTEMCTL_BIN" start caddy
elif [[ -n "$CADDY_BIN" ]]; then
    if [[ -n "$SYSTEMCTL_BIN" ]]; then
        exec "$CADDY_BIN" reload 2>/dev/null || exec "$SYSTEMCTL_BIN" restart caddy
    else
        exec "$CADDY_BIN" reload
    fi
else
    echo "Error: caddy.service is not installed on this VPS host." >&2
    exit 5
fi
