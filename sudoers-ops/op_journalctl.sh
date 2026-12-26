#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Bounded journalctl Read
# Usage: op_journalctl.sh <systemd_unit> [lines 1..200] [priority err|warning|info]
# ==============================================================================
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
    echo "Error: Usage: op_journalctl.sh <unit> [lines] [priority]" >&2
    exit 1
fi

UNIT="$1"
LINES="${2:-50}"
PRIORITY="${3:-}"

if ! [[ "$UNIT" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$ ]]; then
    echo "Error: Invalid systemd unit name '$UNIT'" >&2
    exit 1
fi

if ! [[ "$LINES" =~ ^[0-9]{1,3}$ ]] || (( 10#$LINES < 1 || 10#$LINES > 200 )); then
    echo "Error: Invalid journalctl line count '$LINES' (allowed 1..200)" >&2
    exit 1
fi
LINES="$((10#$LINES))"

if [[ -n "$PRIORITY" ]]; then
    case "$PRIORITY" in
        err|warning|info) ;;
        *)
            echo "Error: Invalid journalctl priority '$PRIORITY' (allowed: err, warning, info)" >&2
            exit 1
            ;;
    esac
fi

JOURNALCTL_BIN=""
if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_JOURNALCTL_BIN:-}" && -x "${LOGXAL_TEST_JOURNALCTL_BIN}" ]]; then
    JOURNALCTL_BIN="${LOGXAL_TEST_JOURNALCTL_BIN}"
else
    for cand in /usr/bin/journalctl /bin/journalctl /usr/sbin/journalctl; do
        if [[ -x "$cand" ]]; then
            JOURNALCTL_BIN="$cand"
            break
        fi
    done
    if [[ -z "$JOURNALCTL_BIN" ]]; then
        JOURNALCTL_BIN="$(command -v journalctl 2>/dev/null || true)"
    fi
fi

if [[ -z "$JOURNALCTL_BIN" || ! -x "$JOURNALCTL_BIN" ]]; then
    echo "Error: journalctl binary not found" >&2
    exit 1
fi

CMD_ARGS=(--no-pager -n "$LINES" -u "$UNIT" --output=short-iso)
if [[ -n "$PRIORITY" ]]; then
    CMD_ARGS+=(-p "$PRIORITY")
fi
CMD_ARGS+=(--since="-6 hours")

exec "$JOURNALCTL_BIN" "${CMD_ARGS[@]}"
