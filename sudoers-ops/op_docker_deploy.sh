#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Confined Docker Deployment & Compose Execution
# Security invariant: Replaces blanket `docker` group membership (host root).
# Enforces hard blocks on privileged flags, dangerous Linux capabilities,
# devices, host/container namespaces, `--mount`, `--allow`, shared mount
# propagation, BuildKit `--output`/`--secret` escapes, host-root / Docker-socket
# / symlink escapes, AND fail-closed Compose YAML policy validation before
# executing `docker compose`.
# ==============================================================================
set -euo pipefail

UNIT_NAME=""
while [[ $# -gt 0 ]]; do
    case "${1:-}" in
        --unit=*)
            UNIT_NAME="${1#--unit=}"
            if [[ ! "$UNIT_NAME" =~ ^logxal-job-[a-f0-9-]+\.(scope|service)$ ]]; then
                echo "Error: Invalid --unit name for op_docker_deploy: $UNIT_NAME" >&2
                exit 1
            fi
            shift
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -lt 1 ]]; then
    echo "Error: op_docker_deploy requires docker subcommand arguments" >&2
    exit 1
fi

# Strip optional leading `docker` binary token
if [[ "$(basename -- "$1")" == "docker" ]]; then
    shift
fi

# Accept `--unit=*` immediately after optional leading `docker` token as well
while [[ $# -gt 0 ]]; do
    case "${1:-}" in
        --unit=*)
            UNIT_NAME="${1#--unit=}"
            if [[ ! "$UNIT_NAME" =~ ^logxal-job-[a-f0-9-]+\.(scope|service)$ ]]; then
                echo "Error: Invalid --unit name for op_docker_deploy: $UNIT_NAME" >&2
                exit 1
            fi
            shift
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -lt 1 ]]; then
    echo "Error: missing docker subcommand" >&2
    exit 1
fi

MEM_KB=$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo "2097152")
MEM_MB=$(( MEM_KB / 1024 ))
CAP_MB=$(( (MEM_MB * 65) / 100 ))
if [[ "$CAP_MB" -lt 512 ]]; then CAP_MB=512; fi
if [[ "$CAP_MB" -gt 4096 ]]; then CAP_MB=4096; fi

# P1-1: Escape logxal-agent.service's ProtectSystem=strict read-only mount namespace via transient Type=oneshot unit.
# Only runs when unescaped (LOGXAL_IN_SCOPE unset), executing as root (or non-root with LOGXAL_TEST_CGROUP_FILE in CI tests),
# and systemd-run + /run/systemd/system are available.
_CGROUP_FILE="/proc/self/cgroup"
_RUN_SYSTEMD_CHECK="/run/systemd/system"
_CAN_ESCAPE=0
if [[ -z "${LOGXAL_IN_SCOPE:-}" ]]; then
    if [[ "$(id -u)" -eq 0 && -d "$_RUN_SYSTEMD_CHECK" ]] && command -v systemd-run >/dev/null 2>&1; then
        _CAN_ESCAPE=1
    elif [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_CGROUP_FILE:-}" ]] && command -v systemd-run >/dev/null 2>&1; then
        _CGROUP_FILE="$LOGXAL_TEST_CGROUP_FILE"
        _CAN_ESCAPE=1
    fi
fi
if [[ "$_CAN_ESCAPE" -eq 1 ]] && grep -qE "logxal-agent\.service|logxal-job-" "$_CGROUP_FILE" 2>/dev/null; then
    SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
    _UNIT_ARGS=()
    if [[ -n "$UNIT_NAME" ]]; then
        _ONESHOOT_UNIT="${UNIT_NAME%.scope}.service"
        _UNIT_ARGS=(--unit="${_ONESHOOT_UNIT}")
    fi
    _SYSTEMD_RUN_BIN="systemd-run"
    if [[ "$(id -u)" -eq 0 && -x /usr/bin/systemd-run ]]; then
        _SYSTEMD_RUN_BIN="/usr/bin/systemd-run"
    fi
    _REEXEC_ARGS=()
    if [[ -n "$UNIT_NAME" ]]; then
        _REEXEC_ARGS=("--unit=${UNIT_NAME}")
    fi
    _REEXEC_ARGS+=("$@")
    # LIVE-20: Bound transient oneshot timeout so short prune/inspect jobs cannot hang past 240s,
    # while allowing full 1800s headroom for heavy image builds & compose cutovers.
    _DEFAULT_JOB_TIMEOUT=1800
    _DOCKER_SUB="${1:-}"
    _DOCKER_ACT="${2:-}"
    if [[ "$_DOCKER_ACT" == "prune" || "$_DOCKER_SUB" == "info" || "$_DOCKER_SUB" == "--version" || "$_DOCKER_SUB" == "ps" || "$_DOCKER_SUB" == "inspect" ]]; then
        _DEFAULT_JOB_TIMEOUT=180
    fi
    _JOB_TIMEOUT_SEC="${LOGXAL_JOB_TIMEOUT_SEC:-$_DEFAULT_JOB_TIMEOUT}"
    if [[ ! "$_JOB_TIMEOUT_SEC" =~ ^[0-9]+$ ]] || [[ "$_JOB_TIMEOUT_SEC" -lt 30 ]] || [[ "$_JOB_TIMEOUT_SEC" -gt 3600 ]]; then
        _JOB_TIMEOUT_SEC="$_DEFAULT_JOB_TIMEOUT"
    fi
    exec "$_SYSTEMD_RUN_BIN" \
        --wait --collect --pipe --quiet \
        "${_UNIT_ARGS[@]}" \
        --property=Type=oneshot \
        --property=StandardInput=null \
        --property="TimeoutStartSec=${_JOB_TIMEOUT_SEC}s" \
        --property="TimeoutStopSec=30s" \
        --property="MemoryMax=${CAP_MB}M" \
        --property="MemorySwapMax=256M" \
        --property="CPUQuota=85%" \
        --property="TasksMax=256" \
        --property=KillMode=control-group \
        --setenv=LOGXAL_IN_SCOPE=1 \
        --setenv="HOME=/var/lib/logxal" \
        --setenv="DOCKER_CONFIG=/var/lib/logxal/.docker" \
        --setenv="TMPDIR=/var/lib/logxal/tmp" \
        --setenv="DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}" \
        --setenv="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        -- /bin/bash "$SELF_PATH" "${_REEXEC_ARGS[@]}" </dev/null
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VALIDATE_COMPOSE_SCRIPT="${SCRIPT_DIR}/_validate_compose.py"

DOCKER_BIN="/usr/bin/docker"
if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_DOCKER_BIN:-}" ]]; then
    DOCKER_BIN="$LOGXAL_TEST_DOCKER_BIN"
elif [[ ! -x "$DOCKER_BIN" ]]; then
    DOCKER_BIN="$(command -v docker || true)"
fi
if [[ -z "$DOCKER_BIN" || ! -x "$DOCKER_BIN" ]]; then
    echo "Error: docker binary not found" >&2
    exit 1
fi

_is_trusted_root_file() {
    local target="$1"
    [[ -n "$target" && -e "$target" ]] || return 1
    if [[ "$(id -u)" -eq 0 ]]; then
        local resolved owner mode_oct
        resolved="$(readlink -f "$target" 2>/dev/null || echo "$target")"
        [[ -f "$resolved" ]] || return 1
        if stat -c '%u %a' "$resolved" >/dev/null 2>&1; then
            read -r owner mode_oct < <(stat -c '%u %a' "$resolved")
        elif stat -f '%u %Lp' "$resolved" >/dev/null 2>&1; then
            read -r owner mode_oct < <(stat -f '%u %Lp' "$resolved")
        else
            return 1
        fi
        [[ "$owner" == "0" ]] || return 1
        if (( (8#${mode_oct} & 022) != 0 )); then
            return 1
        fi
    fi
    return 0
}

_resolve_host_path() {
    local raw="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$raw" 2>/dev/null || true
    elif command -v realpath >/dev/null 2>&1; then
        realpath -m "$raw" 2>/dev/null || true
    else
        printf '%s' "$raw"
    fi
}

_check_managed_host_path() {
    local raw="$1"
    local label="$2"
    if [[ "$raw" == *".."* ]]; then
        echo "Error: Traversal forbidden in ${label}: ${raw}" >&2
        exit 1
    fi
    if [[ "$raw" == "~"* ]]; then
        echo "Error: Home directory expansion forbidden in ${label}: ${raw}" >&2
        exit 1
    fi
    local resolved
    resolved="$(_resolve_host_path "$raw")"
    if [[ -z "$resolved" ]]; then
        echo "Error: Could not resolve path for ${label}: ${raw}" >&2
        exit 1
    fi
    if [[ "$resolved" != /opt/logxal-apps/* && "$resolved" != /opt/logxal-proxy && "$resolved" != /opt/logxal-proxy/* ]]; then
        if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_MANAGED_ROOT:-}" ]]; then
            local _test_root
            _test_root="$(_resolve_host_path "$LOGXAL_TEST_MANAGED_ROOT")"
            if [[ -n "$_test_root" && ("$resolved" == "$_test_root" || "$resolved" == "$_test_root/"*) ]]; then
                return 0
            fi
        fi
        echo "Error: Path outside managed deployment roots forbidden (${label}): ${raw} -> ${resolved}" >&2
        exit 1
    fi
}

_check_env_file_path() {
    local raw="$1"
    local label="$2"
    if [[ "$raw" == *".."* ]]; then
        echo "Error: Traversal forbidden in ${label}: ${raw}" >&2
        exit 1
    fi
    local resolved
    resolved="$(_resolve_host_path "$raw")"
    if [[ -z "$resolved" ]]; then
        echo "Error: Could not resolve path for ${label}: ${raw}" >&2
        exit 1
    fi
    if [[ "$resolved" != /opt/logxal-apps/* && "$resolved" != /opt/logxal-proxy/* && "$resolved" != /var/lib/logxal/tmp/logxal_* && "$resolved" != /tmp/logxal_* && "$resolved" != /private/tmp/logxal_* ]]; then
        if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_MANAGED_ROOT:-}" ]]; then
            local _test_root
            _test_root="$(_resolve_host_path "$LOGXAL_TEST_MANAGED_ROOT")"
            if [[ -n "$_test_root" && "$resolved" == "$_test_root/"* ]]; then
                return 0
            fi
        fi
        echo "Error: Env file path outside managed roots/temp forbidden (${label}): ${raw} -> ${resolved}" >&2
        exit 1
    fi
}

_is_control_network_name() {
    local low
    low="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    [[ "$low" == *"logxal-proxy-ctrl"* || "$low" == *"proxy-ctrl"* || "$low" == *"socket-proxy"* ]]
}

_snapshot_buildkit_secret_spec() {
    local spec="$1"
    local snap_idx="$2"
    if [[ "$spec" == *".."* ]]; then
        echo "Error: Traversal forbidden in BuildKit --secret: ${spec}" >&2
        exit 1
    fi
    local part src_path="" secret_type=""
    local -a _parts _out_parts=()
    IFS=',' read -r -a _parts <<< "$spec"
    for part in "${_parts[@]}"; do
        if [[ "$part" == type=* ]]; then
            secret_type="$(printf '%s' "${part#type=}" | tr '[:upper:]' '[:lower:]')"
            if [[ "$secret_type" != "file" ]]; then
                echo "Error: Only type=file BuildKit secrets are allowed: ${spec}" >&2
                exit 1
            fi
            _out_parts+=("$part")
        elif [[ "$part" == src=* || "$part" == source=* ]]; then
            src_path="${part#*=}"
        else
            _out_parts+=("$part")
        fi
    done
    if [[ -n "$src_path" ]]; then
        local resolved
        resolved="$(_resolve_host_path "$src_path")"
        if [[ -z "$resolved" ]] || [[ "$resolved" != /var/lib/logxal/tmp/logxal_* && "$resolved" != /tmp/logxal_* && "$resolved" != /private/tmp/logxal_* ]]; then
            echo "Error: BuildKit --secret source outside isolated logxal temp dir forbidden: ${src_path} -> ${resolved}" >&2
            exit 1
        fi
        if [[ -z "${BUILD_SNAP_DIR:-}" ]]; then
            if [[ "$(id -u)" -eq 0 && -d /run && -w /run ]]; then
                BUILD_SNAP_DIR="$(mktemp -d /run/logxal-build-snap-XXXXXX)"
            else
                BUILD_SNAP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/logxal-build-snap-XXXXXX")"
            fi
            chmod 0700 "$BUILD_SNAP_DIR"
            trap 'rm -rf -- "${COMPOSE_SNAP_DIR:-}" "${BUILD_SNAP_DIR:-}"' EXIT
        fi
        local snap_file="${BUILD_SNAP_DIR}/secret_${snap_idx}"
        "$PY_BIN" - "$resolved" "$snap_file" <<'PYEOF'
import os, stat, sys
src, dst = sys.argv[1], sys.argv[2]
rfd = os.open(src, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st = os.fstat(rfd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit("Error: BuildKit secret source must be a regular file")
    if st.st_size > 524288:
        raise SystemExit("Error: BuildKit secret source exceeds 512 KiB limit")
    data = os.read(rfd, 524289)
    if len(data) > 524288:
        raise SystemExit("Error: BuildKit secret source exceeds 512 KiB limit")
finally:
    os.close(rfd)
wfd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
try:
    os.write(wfd, data)
finally:
    os.close(wfd)
PYEOF
        _out_parts+=("src=${snap_file}")
    fi
    local joined=""
    for part in "${_out_parts[@]}"; do
        if [[ -z "$joined" ]]; then
            joined="$part"
        else
            joined="${joined},${part}"
        fi
    done
    printf '%s' "$joined"
}

_check_buildkit_secret_spec() {
    _snapshot_buildkit_secret_spec "$1" 0 >/dev/null
}

SUB="$1"
case "$SUB" in
    --version|info|ps|inspect|port|logs|network|compose|build|buildx|image|builder|container|volume|system|run|start|stop|restart|rm|rmi)
        ;;
    *)
        echo "Error: Disallowed docker subcommand: $SUB" >&2
        exit 1
        ;;
esac

# Reject dangerous flags, space-separated and glued variants, `--mount`, `--allow`,
# `--output`, `--secret`, `--ssh`, `--iidfile`, `--metadata-file`, `--cache-to`,
# unsafe `--cache-from`, volume driver overrides, mount propagation, and host escapes
prev=""
compose_subcmd=""
nested_subcmd=""
has_inspect_format=0
arg_idx=0
COMPOSE_FILES=()
PROJECT_DIR=""
for arg in "$@"; do
    arg_idx=$(( arg_idx + 1 ))
    low="$(printf '%s' "$arg" | tr '[:upper:]' '[:lower:]')"

    # Unconditionally forbidden flags (both `--flag` and `--flag=...`)
    case "$low" in
        --privileged|--privileged=*|--pid|--pid=*|--uts|--uts=*|--ipc|--ipc=*|--userns|--userns=*|--cap-add|--cap-add=*|--security-opt|--security-opt=*|--device|--device=*|--device-cgroup-rule|--device-cgroup-rule=*|--mount|--mount=*|--output|--output=*|-o|-o=*|-h=*|--host|--host=*|--context|--context=*|--config|--config=*|--volumes-from|--volumes-from=*|--cgroupns=host|--cgroup-parent|--cgroup-parent=*|--sysctl|--sysctl=*|--network=host|--net=host|--network=container:*|--net=container:*|--allow|--allow=*|--ssh|--ssh=*|--iidfile|--iidfile=*|--metadata-file|--metadata-file=*|--cache-to|--cache-to=*|--label-file|--label-file=*|--cidfile|--cidfile=*|--group-add|--group-add=*|--runtime|--runtime=*|--gpus|--gpus=*|--tmpfs|--tmpfs=*)
            echo "Error: Forbidden container escalation or daemon override flag: $arg" >&2
            exit 1
            ;;
    esac

    if [[ "$SUB" == "volume" ]]; then
        case "$low" in
            --opt|--opt=*|-d|--driver|--driver=*)
                echo "Error: Forbidden docker volume driver/opt flag: $arg" >&2
                exit 1
                ;;
        esac
    fi

    if [[ "$low" == "--cache-from" || "$low" == --cache-from=* ]]; then
        if [[ "$low" == --cache-from=* && ( "$low" == *"type=local"* || "$low" == *"src="* || "$low" == *"source="* ) ]]; then
            echo "Error: Forbidden local --cache-from specification: $arg" >&2
            exit 1
        fi
    elif [[ "$(printf '%s' "$prev" | tr '[:upper:]' '[:lower:]')" == "--cache-from" ]]; then
        if [[ "$low" == *"type=local"* || "$low" == *"src="* || "$low" == *"source="* ]]; then
            echo "Error: Forbidden local --cache-from specification: $prev $arg" >&2
            exit 1
        fi
    fi

    if [[ "$SUB" == "inspect" || ( "$SUB" == "container" && "$nested_subcmd" == "inspect" ) ]]; then
        _inspect_fmt=""
        if [[ "$arg" == "-f" || "$arg" == "--format" ]]; then
            has_inspect_format=1
        elif [[ "$arg" == -f=* || "$arg" == --format=* ]]; then
            has_inspect_format=1
            _inspect_fmt="${arg#*=}"
        elif [[ "$prev" == "-f" || "$prev" == "--format" ]]; then
            _inspect_fmt="$arg"
        fi
        if [[ -n "$_inspect_fmt" ]]; then
            case "$_inspect_fmt" in
                '{{.Id}}'|'{{.Name}}'|'{{.State.Running}}'|'{{.State.Status}}'|'{{.State.Health.Status}}'|'{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}'|'{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}')
                    ;;
                *)
                    echo "Error: Disallowed container inspect format template: $_inspect_fmt" >&2
                    exit 1
                    ;;
            esac
        fi
    fi

    # Restrict nested subcommands for volume / container / builder / image / buildx (AG-01, AG-02)
    if [[ "$arg_idx" -eq 2 ]]; then
        case "$SUB" in
            volume)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    prune|ls|inspect|rm) ;;
                    *) echo "Error: Disallowed docker volume subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
            container)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    prune|ls|inspect|logs|port|start|stop|restart|rm) ;;
                    *) echo "Error: Disallowed docker container subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
            builder)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    prune|version|ls) ;;
                    *) echo "Error: Disallowed docker builder subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
            image)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    ls|inspect|prune|rm) ;;
                    *) echo "Error: Disallowed docker image subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
            buildx)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    build|version) ;;
                    *) echo "Error: Disallowed docker buildx subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
            network)
                nested_subcmd="$low"
                case "$nested_subcmd" in
                    create|ls|inspect|rm|prune) ;;
                    *) echo "Error: Disallowed docker network subcommand: $arg" >&2; exit 1 ;;
                esac
                ;;
        esac
    fi

    # Block control network names unconditionally in `docker network` and `--network`/`--net` flags
    if [[ "$SUB" == "network" ]] && _is_control_network_name "$arg"; then
        echo "Error: Access to Docker control network is forbidden: $arg" >&2
        exit 1
    fi
    if [[ "$arg" == --network=* || "$arg" == --net=* ]]; then
        _net_val="${arg#*=}"
        if _is_control_network_name "$_net_val"; then
            echo "Error: Connecting to Docker control network is forbidden: $arg" >&2
            exit 1
        fi
    fi

    # Block -H and glued -H* (e.g., -Htcp://..., -H=...) case-sensitively
    case "$arg" in
        -H|-H*)
            echo "Error: Forbidden docker host override flag: $arg" >&2
            exit 1
            ;;
    esac

    # Block space-separated host/container namespace and control-network flags
    prev_low="$(printf '%s' "$prev" | tr '[:upper:]' '[:lower:]')"
    if [[ "$prev_low" == "--network" || "$prev_low" == "--net" ]]; then
        if [[ "$low" == "host" || "$low" == container:* ]]; then
            echo "Error: Forbidden host/container network namespace flag: $prev $arg" >&2
            exit 1
        fi
        if _is_control_network_name "$arg"; then
            echo "Error: Connecting to Docker control network is forbidden: $prev $arg" >&2
            exit 1
        fi
    fi
    if [[ "$prev_low" == "--cgroupns" && "$low" == "host" ]]; then
        echo "Error: Forbidden host cgroup namespace flag: $prev $arg" >&2
        exit 1
    fi

    # For `docker compose ...`, enforce strict allowlist for global flags and compose subcommands
    if [[ "$SUB" == "compose" && "$arg_idx" -gt 1 && -z "$compose_subcmd" ]]; then
        if [[ "$prev" != "-f" && "$prev" != "--file" && "$prev" != "-p" && "$prev" != "--project-name" && "$prev" != "--env-file" && "$prev" != "--project-directory" && "$prev" != "--profile" && "$prev" != "--ansi" && "$prev" != "--progress" && "$prev" != "--parallel" ]]; then
            if [[ "$arg" == -* ]]; then
                case "$arg" in
                    -f|--file|-p|--project-name|--env-file|--project-directory|--profile|--ansi|--progress|--parallel|--compatibility|--dry-run|\
                    -f=*|--file=*|-p=*|--project-name=*|--env-file=*|--project-directory=*|--profile=*|--ansi=*|--progress=*|--parallel=*|-f*)
                        ;;
                    *)
                        echo "Error: Disallowed docker compose global flag: $arg" >&2
                        exit 1
                        ;;
                esac
            else
                compose_subcmd="$low"
                case "$compose_subcmd" in
                    up|down|build|pull|ps|logs|port|config|start|stop|restart|rm|version|ls)
                        ;;
                    *)
                        echo "Error: Disallowed docker compose subcommand: $arg" >&2
                        exit 1
                        ;;
                esac
            fi
        fi
    fi
    if [[ "$SUB" == "compose" && "$compose_subcmd" == "down" ]]; then
        if [[ "$low" == "-v" || "$low" == "--volumes" || "$low" == "--rmi" || "$low" == --rmi=* ]]; then
            echo "Error: Destructive docker compose down flag forbidden: $arg" >&2
            exit 1
        fi
    fi

    if [[ "$low" == *"docker.sock"* ]]; then
        echo "Error: Docker socket mount is forbidden from direct CLI arguments" >&2
        exit 1
    fi

    # BuildKit --secret confinement (allow only isolated /var/lib/logxal/tmp/logxal_* or /tmp/logxal_*)
    if [[ "$prev" == "--secret" ]]; then
        _check_buildkit_secret_spec "$arg"
    elif [[ "$arg" == --secret=* ]]; then
        _check_buildkit_secret_spec "${arg#--secret=}"
    fi

    # Volume specifications: `-v <spec>`, `-v=<spec>`, `-v<spec>` (glued), `--volume <spec>`, `--volume=<spec>`
    vol_spec=""
    if [[ "$prev" == "-v" || "$prev" == "--volume" ]]; then
        vol_spec="$arg"
    elif [[ "$arg" == --volume=* ]]; then
        vol_spec="${arg#--volume=}"
    elif [[ "$arg" == -v=* ]]; then
        vol_spec="${arg#-v=}"
    elif [[ "$arg" == -v* && "$arg" != "-v" && "$arg" != "--"* ]]; then
        vol_spec="${arg#-v}"
    fi
    if [[ -n "$vol_spec" ]]; then
        if [[ "$vol_spec" == *".."* ]]; then
            echo "Error: Traversal forbidden in volume specification: $arg" >&2
            exit 1
        fi
        IFS=':' read -r -a _vol_parts <<< "$vol_spec"
        if [[ "${#_vol_parts[@]}" -ge 3 ]]; then
            _vol_opts_low="$(printf '%s' "${_vol_parts[2]}" | tr '[:upper:]' '[:lower:]')"
            if [[ ",${_vol_opts_low}," == *",shared,"* || ",${_vol_opts_low}," == *",rshared,"* || ",${_vol_opts_low}," == *",slave,"* || ",${_vol_opts_low}," == *",rslave,"* ]]; then
                echo "Error: Forbidden volume mount propagation option: $arg" >&2
                exit 1
            fi
        fi
        host_part="${vol_spec%%:*}"
        if [[ "$host_part" == /* || "$host_part" == .* || "$host_part" == "~"* || "$host_part" == *"/"* ]]; then
            _check_managed_host_path "$host_part" "volume mount"
        fi
    fi

    # Confinement for compose files, Dockerfiles, and project directories
    # For `docker compose`, ALWAYS canonicalize relative paths as well (closes relative-path bypass)
    if [[ "$prev" == "-f" || "$prev" == "--file" ]]; then
        if [[ "$SUB" == "compose" ]]; then
            _check_managed_host_path "$arg" "$prev"
            COMPOSE_FILES+=("$(_resolve_host_path "$arg")")
        elif [[ "$arg" == /* || "$arg" == *".."* || -e "$arg" || -L "$arg" ]]; then
            _check_managed_host_path "$arg" "$prev"
        fi
    elif [[ "$prev" == "--project-directory" ]]; then
        _check_managed_host_path "$arg" "$prev"
        PROJECT_DIR="$(_resolve_host_path "$arg")"
    fi

    if [[ "$arg" == -f=* || "$arg" == --file=* ]]; then
        val="${arg#*=}"
        if [[ "$SUB" == "compose" ]]; then
            _check_managed_host_path "$val" "${arg%%=*}"
            COMPOSE_FILES+=("$(_resolve_host_path "$val")")
        elif [[ "$val" == /* || "$val" == *".."* || -e "$val" || -L "$val" ]]; then
            _check_managed_host_path "$val" "${arg%%=*}"
        fi
    elif [[ "$arg" == -f* && "$arg" != "-f" && "$arg" != "--"* ]]; then
        val="${arg#-f}"
        if [[ "$SUB" == "compose" ]]; then
            _check_managed_host_path "$val" "-f"
            COMPOSE_FILES+=("$(_resolve_host_path "$val")")
        elif [[ "$val" == /* || "$val" == *".."* || -e "$val" || -L "$val" ]]; then
            _check_managed_host_path "$val" "-f"
        fi
    elif [[ "$arg" == --project-directory=* ]]; then
        val="${arg#*=}"
        _check_managed_host_path "$val" "--project-directory"
        PROJECT_DIR="$(_resolve_host_path "$val")"
    fi

    # Confinement for --env-file (permits managed app/proxy dirs AND isolated /var/lib/logxal/tmp/logxal_* temp env files)
    if [[ "$prev" == "--env-file" ]]; then
        _check_env_file_path "$arg" "--env-file"
    elif [[ "$arg" == --env-file=* ]]; then
        val="${arg#*=}"
        _check_env_file_path "$val" "--env-file"
    fi

    # Confinement for --build-context name=source (AG-02): block host filesystem paths outside managed roots
    if [[ "$prev" == "--build-context" || "$arg" == --build-context=* ]]; then
        _bc_raw="$arg"
        [[ "$arg" == --build-context=* ]] && _bc_raw="${arg#*=}"
        _bc_src="${_bc_raw#*=}"
        if [[ "$_bc_raw" == *=* && -n "$_bc_src" ]]; then
            case "$_bc_src" in
                docker-image://*|https://*|http://*|oci-layout://*|target:*)
                    ;;
                *)
                    _check_managed_host_path "$_bc_src" "--build-context"
                    ;;
            esac
        fi
    fi

    # Confine build context paths (both absolute and relative) for `docker build` / `docker buildx build`
    # Skip arg_idx=1 (`build`/`buildx` subcommand) and arg_idx=2 (`build`/`version` under `buildx`) under PWD=/ (AG-02)
    if [[ "$SUB" == "build" || "$SUB" == "buildx" ]]; then
        if [[ "$arg_idx" -le 1 ]] || [[ "$SUB" == "buildx" && "$arg_idx" -eq 2 ]]; then
            :
        elif [[ "$arg" == /* && "$prev" != "--secret" && "$prev" != "--env-file" && "$prev" != "--cache-from" && "$prev" != "--cache-to" ]]; then
            _check_managed_host_path "$arg" "build context/path"
        elif [[ "$arg" != -* ]]; then
            case "$prev" in
                -f|--file|-t|--tag|--target|--build-arg|--label|--network|--platform|--progress|\
                -o|--output|--cache-from|--cache-to|--secret|--ssh|--add-host|--ulimit|--shm-size|\
                -m|--memory|-c|--cpu-shares|--cpuset-cpus|--cpuset-mems|--cpu-period|--cpu-quota|\
                --cgroup-parent|--iidfile|--metadata-file|--builder|--build-context|--annotation|\
                --attest|--provenance|--sbom|--allow|--env-file)
                    ;;
                *)
                    _check_managed_host_path "$arg" "build context/path"
                    ;;
            esac
        fi
    fi

    prev="$arg"
done

if [[ "$SUB" == "volume" || "$SUB" == "container" || "$SUB" == "builder" || "$SUB" == "image" || "$SUB" == "buildx" ]] && [[ -z "$nested_subcmd" ]]; then
    echo "Error: docker $SUB requires an explicit allowed nested subcommand" >&2
    exit 1
fi

if [[ ( "$SUB" == "inspect" || ( "$SUB" == "container" && "$nested_subcmd" == "inspect" ) ) && "$has_inspect_format" -ne 1 ]]; then
    echo "Error: docker inspect requires an explicit -f/--format template (never unformatted .Config.Env dumps)" >&2
    exit 1
fi

# SEC-05: Constrain `docker run` to approved images + `--rm` (or `-d` deployment) + safe mounts
if [[ "$SUB" == "run" ]]; then
    _run_has_rm=0
    _run_has_detach=0
    _run_net_none=0
    _run_has_rw_app_mount=0
    _run_image=""
    _run_expect_val=0
    _run_prev=""
    _run_idx=0
    for _rarg in "$@"; do
        _run_idx=$(( _run_idx + 1 ))
        [[ "$_run_idx" -eq 1 ]] && continue
        _rlow="$(printf '%s' "$_rarg" | tr '[:upper:]' '[:lower:]')"
        if [[ "$_run_expect_val" -eq 1 ]]; then
            if [[ "$_run_prev" == "--network" || "$_run_prev" == "--net" ]]; then
                [[ "$_rlow" == "none" ]] && _run_net_none=1
            elif [[ "$_run_prev" == "-v" || "$_run_prev" == "--volume" ]]; then
                if [[ "$_rarg" == *"/opt/logxal-apps/"* && "$_rarg" != *":ro" && "$_rarg" != *".logxal-build"* ]]; then
                    _run_has_rw_app_mount=1
                fi
            fi
            _run_expect_val=0
            _run_prev=""
            continue
        fi
        case "$_rarg" in
            --rm)
                _run_has_rm=1
                ;;
            -d|--detach)
                _run_has_detach=1
                ;;
            --network=none|--net=none)
                _run_net_none=1
                ;;
            -v=*|--volume=*)
                _vval="${_rarg#*=}"
                if [[ "$_vval" == *"/opt/logxal-apps/"* && "$_vval" != *":ro" && "$_vval" != *".logxal-build"* ]]; then
                    _run_has_rw_app_mount=1
                fi
                ;;
            -v*|--volume*)
                if [[ "$_rarg" == "-v" || "$_rarg" == "--volume" ]]; then
                    _run_expect_val=1
                    _run_prev="$_rarg"
                else
                    _vval="${_rarg#-v}"
                    if [[ "$_vval" == *"/opt/logxal-apps/"* && "$_vval" != *":ro" && "$_vval" != *".logxal-build"* ]]; then
                        _run_has_rw_app_mount=1
                    fi
                fi
                ;;
            -i|--interactive|-t|--tty|--init|--read-only|--no-healthcheck|--sig-proxy)
                ;;
            -p|--publish|-e|--env|--env-file|--name|--network|--net|--restart|-m|--memory|--cpus|--pids-limit|-l|--label|-w|--workdir|-u|--user|--entrypoint|-h|--hostname|--log-driver|--log-opt|--ulimit|--shm-size|--add-host|--platform|--pull|--stop-signal|--stop-timeout|--health-cmd|--health-interval|--health-timeout|--health-retries)
                _run_expect_val=1
                _run_prev="$_rarg"
                ;;
            -p=*|--publish=*|-e=*|--env=*|--env-file=*|--name=*|--network=*|--net=*|--restart=*|-m=*|--memory=*|--cpus=*|--pids-limit=*|-l=*|--label=*|-w=*|--workdir=*|-u=*|--user=*|--entrypoint=*|-h=*|--hostname=*|--log-driver=*|--log-opt=*|--ulimit=*|--shm-size=*|--add-host=*|--platform=*|--pull=*|--stop-signal=*|--stop-timeout=*|--health-cmd=*|--health-interval=*|--health-timeout=*|--health-retries=*)
                ;;
            -*)
                echo "Error: Disallowed or unrecognized docker run flag: $_rarg" >&2
                exit 1
                ;;
            *)
                _run_image="$_rarg"
                break
                ;;
        esac
    done
    if [[ "$_run_has_rm" -ne 1 && "$_run_has_detach" -ne 1 ]]; then
        echo "Error: docker run requires either --rm or -d/--detach" >&2
        exit 1
    fi
    if [[ -z "$_run_image" ]]; then
        echo "Error: docker run requires an explicit image argument" >&2
        exit 1
    fi
    if [[ ! "$_run_image" =~ ^(logxal/[a-z0-9][a-z0-9-]*(:[A-Za-z0-9._-]+)?|logxal-[A-Za-z0-9._-]+(:[A-Za-z0-9._-]+)?|(alpine|busybox|nginx|postgres|mysql|mariadb|mongo|redis|caddy)(:[A-Za-z0-9._-]+)?|ghcr\.io/railwayapp/railpack(:[A-Za-z0-9._-]+)?)$ ]]; then
        echo "Error: Disallowed docker run image (must be local logxal-* or approved utility/DB image): $_run_image" >&2
        exit 1
    fi
    if [[ "$_run_has_detach" -ne 1 && "$_run_has_rw_app_mount" -eq 1 && "$_run_net_none" -ne 1 ]]; then
        echo "Error: docker run mounting /opt/logxal-apps/* read-write requires --network=none or :ro mount" >&2
        exit 1
    fi
fi

# Fail-closed Compose YAML policy validation before running `docker compose` (AG-02)
if [[ "$SUB" == "compose" && "$compose_subcmd" != "version" && "$compose_subcmd" != "ls" ]]; then
    if [[ -n "$PROJECT_DIR" ]]; then
        eff_project_dir="$PROJECT_DIR"
    elif [[ "${#COMPOSE_FILES[@]}" -gt 0 ]]; then
        eff_project_dir="$(dirname "${COMPOSE_FILES[0]}")"
    else
        eff_project_dir="$(_resolve_host_path "$PWD")"
    fi
    if [[ "${#COMPOSE_FILES[@]}" -eq 0 ]]; then
        _check_managed_host_path "$eff_project_dir" "compose project directory"
        for _default_cf in "compose.yaml" "compose.yml" "docker-compose.yml" "docker-compose.yaml"; do
            if [[ -f "${eff_project_dir}/${_default_cf}" ]]; then
                _check_managed_host_path "${eff_project_dir}/${_default_cf}" "default compose file"
                COMPOSE_FILES+=("$(_resolve_host_path "${eff_project_dir}/${_default_cf}")")
                break
            fi
        done
        if [[ "${#COMPOSE_FILES[@]}" -eq 0 ]]; then
            case "$compose_subcmd" in
                up|create|run|build|start|restart|config|pull|push|watch)
                    echo "Error: No Docker Compose file found in managed directory '${eff_project_dir}' for policy validation" >&2
                    exit 1
                    ;;
            esac
        fi
    fi

    if [[ "${#COMPOSE_FILES[@]}" -gt 0 ]]; then
        if ! _is_trusted_root_file "$VALIDATE_COMPOSE_SCRIPT"; then
            echo "Error: Compose policy validator missing or untrusted: ${VALIDATE_COMPOSE_SCRIPT}" >&2
            exit 1
        fi
        PY_BIN=""
        for _py_cand in "/opt/logxal/logxal-agent/venv/bin/python" "/usr/bin/python3"; do
            if [[ -x "$_py_cand" ]] && _is_trusted_root_file "$_py_cand"; then
                if "$_py_cand" -c "import yaml" >/dev/null 2>&1; then
                    PY_BIN="$_py_cand"
                    break
                fi
            fi
        done
        if [[ -z "$PY_BIN" && "$(id -u)" -ne 0 ]]; then
            for _dev_py in "${SCRIPT_DIR}/../.venv/bin/python" "$(command -v python3 || true)"; do
                if [[ -n "$_dev_py" && -x "$_dev_py" ]] && "$_dev_py" -c "import yaml" >/dev/null 2>&1; then
                    PY_BIN="$_dev_py"
                    break
                fi
            done
        fi
        if [[ -z "$PY_BIN" ]]; then
            echo "Error: No trusted Python runtime with PyYAML available for compose policy validation" >&2
            exit 1
        fi
        # LOGXAL-063 / P1-1: Create compose snapshot dir in root-owned 0700 storage outside ProtectSystem=strict
        # (prefer /run on root systemd hosts, fallback to /tmp; honor TMPDIR only when non-root for tests).
        if [[ "$(id -u)" -eq 0 ]]; then
            if [[ -d /run && -w /run ]]; then
                COMPOSE_SNAP_DIR="$(mktemp -d /run/logxal-compose-snap-XXXXXX)"
            else
                COMPOSE_SNAP_DIR="$(mktemp -d /tmp/logxal-compose-snap-XXXXXX)"
            fi
        else
            COMPOSE_SNAP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/logxal-compose-snap-XXXXXX")"
        fi
        chmod 0700 "$COMPOSE_SNAP_DIR"
        trap 'rm -rf -- "${COMPOSE_SNAP_DIR:-}" "${BUILD_SNAP_DIR:-}"' EXIT
        SNAP_COMPOSE_FILES=()
        _snap_idx=0
        for _orig_cf in "${COMPOSE_FILES[@]}"; do
            _snap_path="${COMPOSE_SNAP_DIR}/compose_${_snap_idx}.yml"
            "$PY_BIN" - "$_orig_cf" "$_snap_path" <<'PYEOF'
import os, sys
src, dst = sys.argv[1], sys.argv[2]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(src, flags)
try:
    st = os.fstat(fd)
    if not os.path.isfile(src):
        sys.stderr.write(f"Error: Compose file is not a regular file: {src}\n")
        sys.exit(1)
    with os.fdopen(fd, "rb") as rf:
        data = rf.read(2 * 1024 * 1024 + 1)
except Exception:
    try:
        os.close(fd)
    except OSError:
        pass
    raise
if len(data) > 2 * 1024 * 1024:
    sys.stderr.write(f"Error: Compose file exceeds 2 MiB limit: {src}\n")
    sys.exit(1)
out_fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(out_fd, "wb") as wf:
    wf.write(data)
PYEOF
            SNAP_COMPOSE_FILES+=("$_snap_path")
            _snap_idx=$((_snap_idx + 1))
        done

        _val_cmd=("$PY_BIN" "$VALIDATE_COMPOSE_SCRIPT" --project-dir "$eff_project_dir" --snapshot-dir "$COMPOSE_SNAP_DIR")
        if [[ "$eff_project_dir" == "/opt/logxal-proxy" && "${#COMPOSE_FILES[@]}" -eq 1 && "${COMPOSE_FILES[0]}" == "/opt/logxal-proxy/docker-compose.yml" ]]; then
            _val_cmd+=("--allow-managed-proxy")
        elif [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_MANAGED_ROOT:-}" ]]; then
            _test_proxy_root="$(_resolve_host_path "${LOGXAL_TEST_MANAGED_ROOT}/logxal-proxy")"
            if [[ -n "$_test_proxy_root" && "$eff_project_dir" == "$_test_proxy_root" && "${#COMPOSE_FILES[@]}" -eq 1 && "${COMPOSE_FILES[0]}" == "${_test_proxy_root}/docker-compose.yml" ]]; then
                _val_cmd+=("--allow-managed-proxy")
            elif [[ -n "${LOGXAL_TEST_ALLOW_MANAGED_PROXY:-}" && "$eff_project_dir" == "$(_resolve_host_path "$LOGXAL_TEST_MANAGED_ROOT")" && "${#COMPOSE_FILES[@]}" -eq 1 && "$(basename "${COMPOSE_FILES[0]}")" == "docker-compose.yml" ]]; then
                _val_cmd+=("--allow-managed-proxy")
            fi
        fi
        _val_cmd+=("${SNAP_COMPOSE_FILES[@]}")
        "${_val_cmd[@]}"

        # Rebuild docker compose args replacing user-writable -f/--file paths with root-owned snapshots
        # and pinning --project-directory to $eff_project_dir.
        FINAL_ARGS=("compose")
        _has_proj_dir=0
        _skip_next=0
        _snap_cursor=0
        _saw_file_flag=0
        _all_args=("$@")
        for (( _i=1; _i<${#_all_args[@]}; _i++ )); do
            _tok="${_all_args[$_i]}"
            if [[ "$_skip_next" -eq 1 ]]; then
                _skip_next=0
                continue
            fi
            if [[ "$_tok" == "-f" || "$_tok" == "--file" ]]; then
                _saw_file_flag=1
                FINAL_ARGS+=("-f" "${SNAP_COMPOSE_FILES[$_snap_cursor]}")
                _snap_cursor=$((_snap_cursor + 1))
                _skip_next=1
                continue
            elif [[ "$_tok" == -f=* || "$_tok" == --file=* || ( "$_tok" == -f* && "$_tok" != "--"* ) ]]; then
                _saw_file_flag=1
                FINAL_ARGS+=("-f" "${SNAP_COMPOSE_FILES[$_snap_cursor]}")
                _snap_cursor=$((_snap_cursor + 1))
                continue
            elif [[ "$_tok" == "--project-directory" || "$_tok" == --project-directory=* ]]; then
                _has_proj_dir=1
            fi
            FINAL_ARGS+=("$_tok")
        done
        if [[ "$_saw_file_flag" -eq 0 ]]; then
            # Default compose file was discovered in $eff_project_dir; prepend -f snapshot(s) right after `compose`
            _prefix=("compose")
            if [[ "$_has_proj_dir" -eq 0 ]]; then
                _prefix+=("--project-directory" "$eff_project_dir")
                _has_proj_dir=1
            fi
            for _sf in "${SNAP_COMPOSE_FILES[@]}"; do
                _prefix+=("-f" "$_sf")
            done
            FINAL_ARGS=("${_prefix[@]}" "${FINAL_ARGS[@]:1}")
        elif [[ "$_has_proj_dir" -eq 0 ]]; then
            FINAL_ARGS=("compose" "--project-directory" "$eff_project_dir" "${FINAL_ARGS[@]:1}")
        fi
        set -- "${FINAL_ARGS[@]}"
    fi
fi

if [[ "$SUB" == "build" || "$SUB" == "buildx" ]]; then
    _rewritten_args=()
    _secret_idx=0
    _prev_build_tok=""
    for _btok in "$@"; do
        if [[ "$_prev_build_tok" == "--secret" ]]; then
            _rewritten_args+=("$(_snapshot_buildkit_secret_spec "$_btok" "$_secret_idx")")
            _secret_idx=$((_secret_idx + 1))
        elif [[ "$_btok" == --secret=* ]]; then
            _rewritten_args+=("--secret=$(_snapshot_buildkit_secret_spec "${_btok#--secret=}" "$_secret_idx")")
            _secret_idx=$((_secret_idx + 1))
        else
            _rewritten_args+=("$_btok")
        fi
        _prev_build_tok="$_btok"
    done
    set -- "${_rewritten_args[@]}"
fi

if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    UNIT_ARGS=()
    if [[ -n "$UNIT_NAME" ]]; then
        UNIT_ARGS=(--unit="${UNIT_NAME}")
    fi
    if [[ -n "${COMPOSE_SNAP_DIR:-}" || -n "${BUILD_SNAP_DIR:-}" ]]; then
        /usr/bin/systemd-run \
            --scope \
            --quiet \
            "${UNIT_ARGS[@]}" \
            --property="MemoryMax=${CAP_MB}M" \
            --property="MemorySwapMax=256M" \
            --property="CPUQuota=85%" \
            --property="TasksMax=256" \
            --setenv="HOME=/var/lib/logxal" \
            --setenv="DOCKER_CONFIG=/var/lib/logxal/.docker" \
            --setenv="TMPDIR=/var/lib/logxal/tmp" \
            --setenv="DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}" \
            --setenv="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
            -- "$DOCKER_BIN" "$@" </dev/null
        exit $?
    fi
    exec /usr/bin/systemd-run \
        --scope \
        --quiet \
        "${UNIT_ARGS[@]}" \
        --property="MemoryMax=${CAP_MB}M" \
        --property="MemorySwapMax=256M" \
        --property="CPUQuota=85%" \
        --property="TasksMax=256" \
        --setenv="HOME=/var/lib/logxal" \
        --setenv="DOCKER_CONFIG=/var/lib/logxal/.docker" \
        --setenv="TMPDIR=/var/lib/logxal/tmp" \
        --setenv="DOCKER_BUILDKIT=${DOCKER_BUILDKIT:-1}" \
        --setenv="PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
        -- "$DOCKER_BIN" "$@" </dev/null
fi

if [[ -n "${COMPOSE_SNAP_DIR:-}" || -n "${BUILD_SNAP_DIR:-}" ]]; then
    "$DOCKER_BIN" "$@" </dev/null
    exit $?
fi
exec "$DOCKER_BIN" "$@" </dev/null
