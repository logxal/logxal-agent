#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: systemctl reload nginx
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
if [[ -z "$SYSTEMCTL_BIN" ]]; then
    echo "Error: systemctl binary not found" >&2
    exit 1
fi

if "$SYSTEMCTL_BIN" is-active --quiet nginx 2>/dev/null; then
    exec "$SYSTEMCTL_BIN" reload nginx
else
    "$SYSTEMCTL_BIN" enable nginx 2>/dev/null || true
    exec "$SYSTEMCTL_BIN" restart nginx
fi
