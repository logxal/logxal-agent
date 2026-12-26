#!/usr/bin/env bash
# Logxal Sudoers Operation: ufw (strict allowlisted firewall subcommands)
set -euo pipefail
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=128M --property=TasksMax=32 \
            --property=TimeoutStartSec=60s --property=TimeoutStopSec=15s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@" </dev/null
    fi
fi
_validate_public_ip() {
    local RAW_IP="${1:-}"
    if [[ -z "$RAW_IP" || "$RAW_IP" == -* || "$RAW_IP" == */* || "$RAW_IP" =~ [[:space:]] ]]; then
        echo "Error: Invalid IP argument: $RAW_IP" >&2
        return 1
    fi
    local PY_BIN=""
    if [[ -x "/opt/logxal/logxal-agent/venv/bin/python3" ]]; then
        PY_BIN="/opt/logxal/logxal-agent/venv/bin/python3"
    elif command -v python3 >/dev/null 2>&1; then
        PY_BIN="$(command -v python3)"
    else
        echo "Error: python3 not available for IP validation" >&2
        return 1
    fi
    "$PY_BIN" - "$RAW_IP" <<'PYEOF'
import ipaddress
import sys

raw = sys.argv[1].strip()
try:
    ip = ipaddress.ip_address(raw)
except ValueError:
    sys.stderr.write(f"Error: Invalid single IP address: {raw}\n")
    sys.exit(1)

if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
    ip = ip.ipv4_mapped

if (
    not ip.is_global
    or ip.is_loopback
    or ip.is_private
    or ip.is_link_local
    or ip.is_unspecified
    or ip.is_multicast
    or ip.is_reserved
):
    sys.stderr.write(f"Error: Non-public IP rejected for containment: {ip}\n")
    sys.exit(1)

sys.stdout.write(str(ip))
PYEOF
}

_resolve_ufw_bin() {
    if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_UFW_BIN:-}" && -f "${LOGXAL_TEST_UFW_BIN}" && -x "${LOGXAL_TEST_UFW_BIN}" ]]; then
        printf '%s' "${LOGXAL_TEST_UFW_BIN}"
        return 0
    fi
    local candidate
    for candidate in /usr/sbin/ufw /sbin/ufw /usr/bin/ufw /bin/ufw; do
        if [[ -x "$candidate" ]]; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    echo "Error: ufw binary not installed on this host" >&2
    return 1
}

ACTION="${1:-}"
case "$ACTION" in
    status)
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        exec "$UFW_BIN" status
        ;;
    status-verbose)
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        exec "$UFW_BIN" status verbose
        ;;
    enable)
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        exec "$UFW_BIN" --force enable
        ;;
    default-deny)
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        "$UFW_BIN" default deny incoming
        exec "$UFW_BIN" default allow outgoing
        ;;
    default-allow-outgoing)
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        exec "$UFW_BIN" default allow outgoing
        ;;
    allow-port)
        PORT="${2:-}"
        PROTO="${3:-tcp}"
        if [[ ! "$PORT" =~ ^[0-9]{1,5}$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
            echo "Error: Invalid port: $PORT" >&2
            exit 1
        fi
        PORT="$((10#$PORT))"
        if [[ "$PROTO" != "tcp" && "$PROTO" != "udp" ]]; then
            echo "Error: Invalid protocol: $PROTO" >&2
            exit 1
        fi
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        exec "$UFW_BIN" allow "${PORT}/${PROTO}"
        ;;
    deny-ip)
        if [[ $# -ne 2 ]]; then
            echo "Error: deny-ip requires exactly one IP argument" >&2
            exit 1
        fi
        IP="$(_validate_public_ip "$2")" || exit 1
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        DENY_OUT=""
        if DENY_OUT="$("$UFW_BIN" insert 1 deny from "${IP}" to any comment "logxal-contain" 2>&1)"; then
            [[ -n "$DENY_OUT" ]] && printf '%s\n' "$DENY_OUT"
            exit 0
        else
            DENY_RC=$?
            # Empty UFW chains reject `insert 1` with "Invalid position '1'"; append safely instead.
            if [[ "$DENY_OUT" == *"Invalid position"* ]]; then
                exec "$UFW_BIN" deny from "${IP}" to any comment "logxal-contain"
            fi
            [[ -n "$DENY_OUT" ]] && printf '%s\n' "$DENY_OUT" >&2
            exit "$DENY_RC"
        fi
        ;;
    unblock-ip)
        if [[ $# -ne 2 ]]; then
            echo "Error: unblock-ip requires exactly one IP argument" >&2
            exit 1
        fi
        IP="$(_validate_public_ip "$2")" || exit 1
        UFW_BIN="$(_resolve_ufw_bin)" || exit 1
        DEL_OUT=""
        if DEL_OUT="$("$UFW_BIN" --force delete deny from "${IP}" to any 2>&1)"; then
            [[ -n "$DEL_OUT" ]] && printf '%s\n' "$DEL_OUT"
            exit 0
        else
            DEL_RC=$?
            if [[ "$DEL_OUT" == *"Could not delete non-existent rule"* ]]; then
                echo "UFW deny rule for ${IP} already absent"
                exit 0
            fi
            [[ -n "$DEL_OUT" ]] && printf '%s\n' "$DEL_OUT" >&2
            exit "$DEL_RC"
        fi
        ;;
    *)
        echo "Error: Disallowed op_ufw action: $ACTION" >&2
        exit 1
        ;;
esac
