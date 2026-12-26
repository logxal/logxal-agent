#!/usr/bin/env bash
# Logxal Sudoers Operation: contain_proc (PID + live /proc/<pid>/comm verified containment signals)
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

_is_protected_daemon() {
    local name
    name="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]')"
    case "$name" in
        systemd|systemd-journal|systemd-journald|systemd-udevd|systemd-logind|systemd-network|systemd-resolve|init|sshd|logxal-agent|postgres|postgresql|mysqld|mariadbd|mongod|redis-server|dockerd|docker-proxy|containerd|containerd-shim|nginx|caddy|apache2|httpd|cron|crond|ufw|iptables|nft|sudo|su|polkitd|dbus-daemon|rsyslogd|fail2ban-server)
            return 0
            ;;
        *)
            return 1
            ;;
    esac
}

_verify_proc_starttime() {
    local target_pid="$1"
    local expected_start="$2"
    [[ -z "$expected_start" ]] && return 0
    local stat_path="/proc/${target_pid}/stat"
    if [[ ! -r "$stat_path" ]]; then
        echo "Error: Process ${target_pid} stat entry is unreadable for starttime check" >&2
        return 1
    fi
    local raw_stat
    raw_stat="$(cat "$stat_path" 2>/dev/null || true)"
    if [[ "$raw_stat" != *") "* ]]; then
        echo "Error: Unable to parse /proc/${target_pid}/stat for starttime check" >&2
        return 1
    fi
    local after_comm="${raw_stat##*) }"
    local IFS=$' \t\n'
    local -a stat_fields=()
    read -ra stat_fields <<< "$after_comm"
    local live_start="${stat_fields[19]:-}"
    if [[ ! "$live_start" =~ ^[0-9]+$ || "$live_start" != "$expected_start" ]]; then
        echo "Error: Process starttime mismatch for PID ${target_pid}: expected '${expected_start}', found '${live_start}'" >&2
        return 1
    fi
    return 0
}

ACTION="${1:-}"
PID="${2:-}"
EXPECTED_COMM="${3:-}"
EXPECTED_STARTTIME="${4:-}"

if [[ $# -lt 3 || $# -gt 4 ]]; then
    echo "Error: Usage: op_contain_proc.sh <freeze-pid|resume-pid|terminate-pid> <pid> <expected_comm> [expected_starttime]" >&2
    exit 1
fi

case "$ACTION" in
    freeze-pid|resume-pid|terminate-pid)
        ;;
    *)
        echo "Error: Disallowed op_contain_proc action: $ACTION" >&2
        exit 1
        ;;
esac

if [[ ! "$PID" =~ ^[0-9]+$ ]] || (( 10#$PID < 100 || 10#$PID > 4194304 )); then
    echo "Error: Invalid or protected PID (must be integer >= 100): $PID" >&2
    exit 1
fi
PID="$((10#$PID))"

if [[ "$PID" == "$$" || "$PID" == "$PPID" ]]; then
    echo "Error: Cannot signal containment wrapper or parent process (PID ${PID})" >&2
    exit 1
fi

if [[ -z "$EXPECTED_COMM" || "$EXPECTED_COMM" == *"/"* || ! "$EXPECTED_COMM" =~ ^[A-Za-z0-9._:@\ +-]{1,64}$ ]]; then
    echo "Error: Invalid expected_comm format" >&2
    exit 1
fi

if [[ -n "$EXPECTED_STARTTIME" && ! "$EXPECTED_STARTTIME" =~ ^[0-9]{1,32}$ ]]; then
    echo "Error: Invalid expected_starttime format" >&2
    exit 1
fi

if _is_protected_daemon "$EXPECTED_COMM"; then
    echo "Error: Protected system daemon cannot be signaled: $EXPECTED_COMM" >&2
    exit 1
fi

PROC_COMM_PATH="/proc/${PID}/comm"
if [[ ! -r "$PROC_COMM_PATH" ]]; then
    echo "Error: Process ${PID} does not exist or /proc entry is unreadable" >&2
    exit 1
fi

LIVE_COMM="$(tr -d '\r\n' < "$PROC_COMM_PATH")"
if _is_protected_daemon "$LIVE_COMM"; then
    echo "Error: Live process ${PID} (${LIVE_COMM}) is a protected system daemon" >&2
    exit 1
fi

if [[ -L "/proc/${PID}/exe" ]]; then
    LIVE_EXE_BASE="$(basename "$(readlink -f "/proc/${PID}/exe" 2>/dev/null || true)")"
    if _is_protected_daemon "$LIVE_EXE_BASE"; then
        echo "Error: Live executable ${PID} (${LIVE_EXE_BASE}) belongs to a protected system daemon" >&2
        exit 1
    fi
fi

if [[ -r "/proc/${PID}/cmdline" ]]; then
    LIVE_CMDLINE="$(tr '\0' ' ' < "/proc/${PID}/cmdline" 2>/dev/null || true)"
    if [[ "$LIVE_CMDLINE" == *"/opt/logxal/logxal-agent/"* || "$LIVE_CMDLINE" == *"logxal-agent/agent.py"* || "$LIVE_CMDLINE" == *"/opt/logxal/logxal-backend/"* || "$LIVE_CMDLINE" == *"/opt/logxal/logxal-frontend/"* ]]; then
        echo "Error: Protected Logxal platform process cannot be targeted (PID ${PID})" >&2
        exit 1
    fi
fi

if [[ "$LIVE_COMM" != "$EXPECTED_COMM" ]]; then
    echo "Error: Process comm mismatch for PID ${PID}: expected '${EXPECTED_COMM}', found '${LIVE_COMM}'" >&2
    exit 1
fi

_verify_proc_starttime "$PID" "$EXPECTED_STARTTIME" || exit 1

case "$ACTION" in
    freeze-pid)
        exec /bin/kill -s STOP "$PID"
        ;;
    resume-pid)
        exec /bin/kill -s CONT "$PID"
        ;;
    terminate-pid)
        /bin/kill -s TERM "$PID"
        for _ in $(seq 1 12); do
            if ! /bin/kill -0 "$PID" 2>/dev/null; then
                echo "Terminated PID ${PID} (${EXPECTED_COMM}) cleanly via SIGTERM"
                exit 0
            fi
            if grep -qE '^State:[[:space:]]*Z' "/proc/${PID}/status" 2>/dev/null; then
                echo "Terminated PID ${PID} (${EXPECTED_COMM}) (zombie awaiting parent reap)"
                exit 0
            fi
            sleep 0.25
        done
        if [[ ! -r "$PROC_COMM_PATH" ]]; then
            echo "Terminated PID ${PID} (${EXPECTED_COMM}) cleanly via SIGTERM"
            exit 0
        fi
        RECHECK_COMM="$(tr -d '\r\n' < "$PROC_COMM_PATH" 2>/dev/null || true)"
        if _is_protected_daemon "$RECHECK_COMM" || [[ "$RECHECK_COMM" != "$EXPECTED_COMM" ]]; then
            echo "Error: Aborting SIGKILL for PID ${PID}: process identity changed to '${RECHECK_COMM}'" >&2
            exit 1
        fi
        _verify_proc_starttime "$PID" "$EXPECTED_STARTTIME" || exit 1
        exec /bin/kill -s KILL "$PID"
        ;;
esac
