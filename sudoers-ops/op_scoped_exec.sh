#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Bounded Transient Cgroup Scope for Unprivileged Work
# Security invariant: NEVER executes commands as root; ALWAYS drops privileges
# immediately back to `logxal:logxal` via systemd-run --uid/--gid and strictly
# allows only `git`, `railpack`, or `python3 -m executor.backup|executor.restore`
# (Docker commands must use `op_docker_deploy.sh` or `op_docker_readonly.sh`).
# Purpose: Escapes logxal-agent.service's tight 64M daemon cgroup so builds,
# git clones, and backups do not trigger kernel OOM-kills.
# ==============================================================================
set -euo pipefail

ASKPASS_FILE=""
UNIT_NAME=""
STOP_UNIT=""

while [[ $# -gt 0 ]]; do
    case "${1:-}" in
        --askpass=*)
            ASKPASS_FILE="${1#--askpass=}"
            shift
            ;;
        --unit=*)
            UNIT_NAME="${1#--unit=}"
            shift
            ;;
        --stop-unit)
            if [[ $# -lt 2 ]]; then
                echo "Error: --stop-unit requires a unit name" >&2
                exit 1
            fi
            STOP_UNIT="$2"
            shift 2
            ;;
        --stop-unit=*)
            STOP_UNIT="${1#--stop-unit=}"
            shift
            ;;
        *)
            break
            ;;
    esac
done

# AG-06: Cleanly stop/kill a timed-out or cancelled transient Logxal job unit
if [[ -n "$STOP_UNIT" ]]; then
    if [[ $# -ne 0 ]]; then
        echo "Error: --stop-unit does not accept extra arguments" >&2
        exit 1
    fi
    if [[ ! "$STOP_UNIT" =~ ^logxal-job-[a-f0-9-]+\.(scope|service)$ ]]; then
        echo "Error: Invalid unit name for --stop-unit: $STOP_UNIT" >&2
        exit 1
    fi
    if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
        /usr/bin/systemctl stop -- "$STOP_UNIT" 2>/dev/null || true
        if /usr/bin/systemctl is-active --quiet -- "$STOP_UNIT" 2>/dev/null; then
            /usr/bin/systemctl kill -s SIGKILL -- "$STOP_UNIT" 2>/dev/null || true
        fi
    fi
    exit 0
fi

if [[ -n "$UNIT_NAME" ]]; then
    if [[ ! "$UNIT_NAME" =~ ^logxal-job-[a-f0-9-]+\.(scope|service)$ ]]; then
        echo "Error: Invalid --unit name for op_scoped_exec: $UNIT_NAME" >&2
        exit 1
    fi
fi

if [[ $# -lt 1 ]]; then
    echo "Error: op_scoped_exec requires target command" >&2
    exit 1
fi

CMD="$1"
shift
BASE_CMD="$(basename "$CMD")"

_resolve_canonical_bin() {
    local raw="$1"
    local candidate="$raw"
    if [[ "$candidate" != */* ]]; then
        candidate="$(PATH="/usr/local/bin:/usr/bin:/bin" command -v "$candidate" 2>/dev/null || true)"
    fi
    if [[ -z "$candidate" || "$candidate" == *".."* ]]; then
        return 1
    fi
    if command -v readlink >/dev/null 2>&1; then
        readlink -f -- "$candidate" 2>/dev/null || true
    elif command -v realpath >/dev/null 2>&1; then
        realpath -e -- "$candidate" 2>/dev/null || true
    else
        printf '%s' "$candidate"
    fi
}

RESOLVED_CMD="$(_resolve_canonical_bin "$CMD" || true)"
if [[ -z "$RESOLVED_CMD" || ! -f "$RESOLVED_CMD" || ! -x "$RESOLVED_CMD" ]]; then
    echo "Error: Disallowed or missing binary for op_scoped_exec: $CMD" >&2
    exit 1
fi

EXEC_CMD="$RESOLVED_CMD"
case "$BASE_CMD" in
    docker)
        echo "Error: Disallowed binary for op_scoped_exec: docker (use op_docker_deploy.sh or op_docker_readonly.sh)" >&2
        exit 1
        ;;
    git)
        case "$RESOLVED_CMD" in
            /usr/bin/git|/usr/local/bin/git) ;;
            *)
                echo "Error: Disallowed git binary path: $CMD -> $RESOLVED_CMD" >&2
                exit 1
                ;;
        esac
        ;;
    railpack)
        case "$RESOLVED_CMD" in
            /usr/local/bin/railpack|/usr/bin/railpack) ;;
            *)
                echo "Error: Disallowed railpack binary path: $CMD -> $RESOLVED_CMD" >&2
                exit 1
                ;;
        esac
        ;;
    python3|python)
        if [[ "${1:-}" != "-m" ]] || [[ "${2:-}" != "executor.backup" && "${2:-}" != "executor.restore" ]]; then
            echo "Error: op_scoped_exec only allows python3 -m executor.backup|executor.restore" >&2
            exit 1
        fi
        case "$RESOLVED_CMD" in
            /usr/bin/python3|/usr/bin/python3.*|/opt/logxal/logxal-agent/venv/bin/python*)
                ;;
            *)
                echo "Error: Disallowed python binary path: $CMD -> $RESOLVED_CMD" >&2
                exit 1
                ;;
        esac
        # Preserve venv symlink path as argv[0] so Python activates pyvenv.cfg cleanly
        if [[ "$CMD" == "/opt/logxal/logxal-agent/venv/bin/python3" || "$CMD" == "/opt/logxal/logxal-agent/venv/bin/python" ]]; then
            EXEC_CMD="$CMD"
        fi
        ;;
    *)
        echo "Error: Disallowed binary for op_scoped_exec: $CMD" >&2
        exit 1
        ;;
esac

if [[ -n "$ASKPASS_FILE" ]]; then
    if [[ "$BASE_CMD" != "git" ]]; then
        echo "Error: --askpass is only permitted with git" >&2
        exit 1
    fi
    if [[ ! "$ASKPASS_FILE" =~ ^(/var/lib/logxal/tmp|/tmp)/logxal_ak_[a-f0-9]+\.sh$ ]] || [[ -L "$ASKPASS_FILE" ]] || [[ ! -f "$ASKPASS_FILE" ]] || [[ ! -O "$ASKPASS_FILE" && "$(stat -c '%U' "$ASKPASS_FILE" 2>/dev/null || true)" != "logxal" ]]; then
        echo "Error: Invalid askpass helper path" >&2
        exit 1
    fi
fi

# Compute dynamic host-aware MemoryMax (60% of host RAM, clamped [512M, 2048M])
MEM_KB=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo "1048576")
MEM_MB=$(( MEM_KB / 1024 ))
CAP_MB=$(( (MEM_MB * 60) / 100 ))
if [[ "$CAP_MB" -lt 512 ]]; then CAP_MB=512; fi
if [[ "$CAP_MB" -gt 2048 ]]; then CAP_MB=2048; fi

umask 0022

if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    SETENV_ARGS=(
        --setenv="HOME=/var/lib/logxal"
        --setenv="DOCKER_CONFIG=/var/lib/logxal/.docker"
        --setenv="TMPDIR=/var/lib/logxal/tmp"
        --setenv="DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}"
        --setenv="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    if [[ -n "$ASKPASS_FILE" ]]; then
        SETENV_ARGS+=(--setenv="GIT_ASKPASS=${ASKPASS_FILE}" --setenv="GIT_TERMINAL_PROMPT=0")
    fi
    UNIT_ARGS=()
    if [[ -n "$UNIT_NAME" ]]; then
        UNIT_ARGS=(--unit="${UNIT_NAME}")
    fi
    exec /usr/bin/systemd-run \
        --scope \
        --quiet \
        "${UNIT_ARGS[@]}" \
        --uid=logxal \
        --gid=logxal \
        --property="MemoryMax=${CAP_MB}M" \
        --property="MemorySwapMax=256M" \
        --property="CPUQuota=85%" \
        --property="TasksMax=256" \
        "${SETENV_ARGS[@]}" \
        -- "$EXEC_CMD" "$@"
fi

if command -v runuser >/dev/null 2>&1; then
    ENV_ARGS=(
        "HOME=/var/lib/logxal"
        "DOCKER_CONFIG=/var/lib/logxal/.docker"
        "TMPDIR=/var/lib/logxal/tmp"
        "DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    )
    if [[ -n "$ASKPASS_FILE" ]]; then
        ENV_ARGS+=("GIT_ASKPASS=${ASKPASS_FILE}" "GIT_TERMINAL_PROMPT=0")
    fi
    exec runuser -u logxal -- /usr/bin/env "${ENV_ARGS[@]}" "$EXEC_CMD" "$@"
fi

echo "Error: Neither systemd-run nor runuser available for privilege drop" >&2
exit 1
