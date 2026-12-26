#!/usr/bin/env bash
# ==============================================================================
# Logxal Safe Automated Hardening Engine (harden.sh)
#
# Executes safe, deterministic, whitelisted Linux hardening:
#   0. Escapes tight daemon cgroup/sandbox via transient root systemd-run unit
#   1. Dynamic SSH port discovery (all listeners) & fail-closed validation
#   2. UFW firewall enablement with 60-second auto-rollback fail-safe
#   3. 2GB swapfile allocation with 0600 permissions & /etc/fstab persistence
#   4. fail2ban brute-force defense installation & enablement
#   5. Unattended security updates configuration & active verification
#   6. Post-hardening verification audit (--security-only --json)
#
# Safe for unattended execution by Logxal Agent daemon.
# ==============================================================================

set -uo pipefail

# Pre-scan optional internal --unit=logxal-job-<hex>.service injected by agent runner
# so timed-out/cancelled hardening runs can be terminated cleanly via op_scoped_exec.sh --stop-unit.
HARDEN_UNIT=""
FORWARD_ARGS=()
for _raw_arg in "$@"; do
    case "$_raw_arg" in
        --unit=*)
            _cand_unit="${_raw_arg#--unit=}"
            if [[ ! "$_cand_unit" =~ ^logxal-job-[a-f0-9-]+\.service$ ]]; then
                echo "ERROR: Invalid hardening unit name: ${_cand_unit}" >&2
                exit 1
            fi
            HARDEN_UNIT="$_cand_unit"
            ;;
        *)
            FORWARD_ARGS+=("$_raw_arg")
            ;;
    esac
done

# Step 0: Escape logxal-agent.service's tight 64M cgroup & ProtectKernelTunables
# sandbox by re-executing inside a bounded root transient systemd service unit.
# Note: Type=oneshot uses TimeoutStartSec= (NOT RuntimeMaxSec=, which does not apply to ExecStart=).
if [ "${LOGXAL_HARDEN_SCOPED:-0}" != "1" ] \
    && [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ] \
    && [ -d /run/systemd/system ] \
    && command -v systemd-run >/dev/null 2>&1; then
    SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
    HOST_MEM_MB=$(awk '/^MemTotal:/ {print int($2 / 1024)}' /proc/meminfo 2>/dev/null || echo 1024)
    if ! [[ "$HOST_MEM_MB" =~ ^[0-9]+$ ]] || [ "$HOST_MEM_MB" -le 0 ]; then
        HOST_MEM_MB=1024
    fi
    HARDEN_MEM_MB=$((HOST_MEM_MB / 2))
    if [ "$HARDEN_MEM_MB" -lt 512 ]; then
        HARDEN_MEM_MB=512
    elif [ "$HARDEN_MEM_MB" -gt 1024 ]; then
        HARDEN_MEM_MB=1024
    fi
    SYSTEMD_RUN_ARGS=(
        --wait
        --collect
        --pipe
        --quiet
    )
    if [ -n "$HARDEN_UNIT" ]; then
        SYSTEMD_RUN_ARGS+=("--unit=${HARDEN_UNIT}")
    fi
    SYSTEMD_RUN_ARGS+=(
        --property=Type=oneshot
        --property=StandardInput=null
        "--property=MemoryMax=${HARDEN_MEM_MB}M"
        --property=MemorySwapMax=256M
        --property=CPUQuota=80%
        --property=TasksMax=128
        --property=TimeoutStartSec=480s
        --property=TimeoutStopSec=30s
        --property=KillMode=control-group
        --setenv=LOGXAL_HARDEN_SCOPED=1
    )
    if [ ${#FORWARD_ARGS[@]} -gt 0 ]; then
        exec systemd-run "${SYSTEMD_RUN_ARGS[@]}" -- /bin/bash "$SELF_PATH" "${FORWARD_ARGS[@]}" </dev/null
    else
        exec systemd-run "${SYSTEMD_RUN_ARGS[@]}" -- /bin/bash "$SELF_PATH" </dev/null
    fi
fi

# Replace positional params with stripped FORWARD_ARGS (without --unit=...)
if [ ${#FORWARD_ARGS[@]} -gt 0 ]; then
    set -- "${FORWARD_ARGS[@]}"
else
    set --
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_SCRIPT="${SCRIPT_DIR}/audit.sh"
if [ ! -f "$AUDIT_SCRIPT" ]; then
    AUDIT_SCRIPT="/opt/logxal/logxal-agent/audit.sh"
fi

# Bounded execution helper so no external subprocess can hang indefinitely
_TIMEOUT_BIN=""
_TIMEOUT_HAS_KILL_AFTER=false
if command -v timeout >/dev/null 2>&1; then
    _TIMEOUT_BIN="$(command -v timeout)"
    if "$_TIMEOUT_BIN" -k 1 1 true >/dev/null 2>&1; then
        _TIMEOUT_HAS_KILL_AFTER=true
    fi
fi

_run_timed() {
    local secs="$1"
    shift
    if [ -n "$_TIMEOUT_BIN" ]; then
        if [ "$_TIMEOUT_HAS_KILL_AFTER" = true ]; then
            "$_TIMEOUT_BIN" -k 10 "$secs" "$@" </dev/null
        else
            "$_TIMEOUT_BIN" "$secs" "$@" </dev/null
        fi
    else
        "$@" </dev/null
    fi
}

_apt_update() {
    _run_timed 120 env DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=30 \
        update -qq >/dev/null 2>&1
}

_apt_install() {
    _run_timed 180 env DEBIAN_FRONTEND=noninteractive apt-get \
        -o DPkg::Lock::Timeout=30 \
        -o Dpkg::Options::="--force-confdef" \
        -o Dpkg::Options::="--force-confold" \
        install -y -qq "$@" >/dev/null 2>&1
}

# Parse arguments (supports selective flags; defaults to all when none specified)
TARGET_SSH_PORT=""
PRESERVE_PORTS="${LOGXAL_UFW_PRESERVE_PORTS:-}"
SELECTIVE_MODE=false
DO_UFW=false
DO_SWAP=false
DO_FAIL2BAN=false
DO_UPDATES=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ssh-port)
            TARGET_SSH_PORT="${2:-}"
            shift 2
            ;;
        --preserve-ports=*)
            PRESERVE_PORTS="${1#--preserve-ports=}"
            shift
            ;;
        --preserve-ports)
            if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == --* ]]; then
                echo "Error: --preserve-ports requires a comma-separated port list" >&2
                exit 1
            fi
            PRESERVE_PORTS="${2}"
            shift 2
            ;;
        --enable-ufw)
            SELECTIVE_MODE=true
            DO_UFW=true
            shift
            ;;
        --create-swap)
            SELECTIVE_MODE=true
            DO_SWAP=true
            shift
            ;;
        --install-fail2ban)
            SELECTIVE_MODE=true
            DO_FAIL2BAN=true
            shift
            ;;
        --enable-unattended-upgrades)
            SELECTIVE_MODE=true
            DO_UPDATES=true
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [ "$SELECTIVE_MODE" = false ]; then
    DO_UFW=true
    DO_SWAP=true
    DO_FAIL2BAN=true
    DO_UPDATES=true
fi

STEP_ERRORS=()
record_step_error() {
    local msg="$1"
    STEP_ERRORS+=("$msg")
    echo "ERROR: ${msg}" >&2
}

# Step 1: Deterministic SSH Port Discovery & Validation (supports multi-port sshd)
SSH_PORTS=()
add_ssh_port() {
    local p="$1"
    if [ -n "$p" ] && [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; then
        local existing
        for existing in "${SSH_PORTS[@]:-}"; do
            if [ "$existing" = "$p" ]; then
                return 0
            fi
        done
        SSH_PORTS+=("$p")
    fi
}

if [ -n "$TARGET_SSH_PORT" ]; then
    add_ssh_port "$TARGET_SSH_PORT"
fi

if command -v sshd >/dev/null 2>&1; then
    _SSHD_T_OUT=$(_run_timed 10 sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || _run_timed 10 sshd -T -C user=root 2>/dev/null || true)
    while IFS= read -r _p; do
        add_ssh_port "$_p"
    done < <(echo "$_SSHD_T_OUT" | grep -i '^port ' | awk '{print $2}' || true)
fi

if command -v systemctl >/dev/null 2>&1; then
    while IFS= read -r _p; do
        add_ssh_port "$_p"
    done < <(systemctl show -p Listen ssh.socket 2>/dev/null | grep -Eo ':[0-9]+' | tr -d ':' || true)
fi

while IFS= read -r _p; do
    add_ssh_port "$_p"
done < <(grep -Eih '^\s*ListenStream\s*=\s*([0-9]+|.*:[0-9]+)' /etc/systemd/system/ssh.socket.d/*.conf 2>/dev/null | grep -Eo '[0-9]+\s*$' | tr -d '[:space:]' || true)

if command -v ss >/dev/null 2>&1; then
    while IFS= read -r _p; do
        add_ssh_port "$_p"
    done < <(_run_timed 10 ss -tulpn 2>/dev/null | grep -E '"(sshd|ssh\.socket)"' | awk '{for(i=1;i<=NF;i++) if($i ~ /:[0-9]+$/) {print $i; break}}' | awk -F':' '{print $NF}' || true)
    while IFS= read -r _p; do
        add_ssh_port "$_p"
    done < <(_run_timed 10 ss -tnp 2>/dev/null | grep -E 'ESTAB.*sshd' | awk '{print $4}' | awk -F':' '{print $NF}' || true)
fi

if [ -n "${SSH_CONNECTION:-}" ]; then
    _conn_port=$(echo "$SSH_CONNECTION" | awk '{print $4}')
    add_ssh_port "$_conn_port"
fi

while IFS= read -r _p; do
    add_ssh_port "$_p"
done < <(grep -Eih '^\s*Port\s+[0-9]+' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' || true)

if [ ${#SSH_PORTS[@]} -eq 0 ]; then
    SSH_PORTS=("22")
fi

SSH_PORT="${SSH_PORTS[0]}"

# FAIL-CLOSED VALIDATION: Ensure primary SSH port is valid
if ! [[ "$SSH_PORT" =~ ^[0-9]+$ ]] || [ "$SSH_PORT" -lt 1 ] || [ "$SSH_PORT" -gt 65535 ]; then
    echo "ERROR: Could not deterministically verify active SSH port. Aborting hardening to prevent lockout." >&2
    exit 1
fi

# Step 2: Configure UFW Firewall with 60-Second Auto-Rollback Timer
if [ "$DO_UFW" = true ]; then
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v ufw >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            _apt_update || true
            _apt_install ufw || true
        fi
    fi
    if ! command -v ufw >/dev/null 2>&1; then
        record_step_error "UFW is not installed on this host and could not be installed automatically. Configure firewalld/nftables manually."
    else
        # EDGE-01: Snapshot prior UFW state + rules so rollback restores pre-existing firewall rules
        # instead of blindly wiping firewalls with `ufw disable`.
        PRIOR_UFW_ACTIVE="false"
        if _run_timed 10 ufw status 2>/dev/null | grep -iq "status: active"; then
            PRIOR_UFW_ACTIVE="true"
        fi
        UFW_BACKUP_DIR="$(mktemp -d /run/logxal-ufw-bak.XXXXXX 2>/dev/null || mktemp -d /tmp/logxal-ufw-bak.XXXXXX)"
        chmod 700 "$UFW_BACKUP_DIR" 2>/dev/null || true
        for _ufw_rule_file in /etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/after.rules /etc/default/ufw; do
            if [ -f "$_ufw_rule_file" ]; then
                cp -p "$_ufw_rule_file" "$UFW_BACKUP_DIR/" 2>/dev/null || true
            fi
        done

        # EDGE-01: Warn about non-HTTP/SSH public listening sockets before default deny incoming
        if command -v ss >/dev/null 2>&1; then
            _PUB_PORTS=$(ss -tuln 2>/dev/null | awk 'NR>1 && ($5 ~ /^(0\.0\.0\.0|\*|\[::\]|:::):/) {n=split($5,a,":"); p=a[n]; if (p ~ /^[0-9]+$/ && p != 80 && p != 443) print p}' | sort -nu | tr '\n' ',' | sed 's/,$//' || true)
            if [ -n "$_PUB_PORTS" ]; then
                echo "INFO: Public listening ports detected prior to UFW enable: ${_PUB_PORTS}" >&2
            fi
        fi

        # Pre-configure firewall rules BEFORE enabling (allow ALL detected SSH ports, preserving existing rules)
        _run_timed 15 ufw default deny incoming >/dev/null 2>&1 || true
        _run_timed 15 ufw default allow outgoing >/dev/null 2>&1 || true
        for _sp in "${SSH_PORTS[@]}"; do
            _run_timed 15 ufw allow "${_sp}/tcp" comment "SSH (Logxal Safe Rule)" >/dev/null 2>&1 || true
        done
        _run_timed 15 ufw allow 80/tcp comment "HTTP (Web Traffic)" >/dev/null 2>&1 || true
        _run_timed 15 ufw allow 443/tcp comment "HTTPS (Web Traffic)" >/dev/null 2>&1 || true
        if [ -n "${PRESERVE_PORTS:-}" ]; then
            IFS=',' read -r -a _pres_list <<< "$PRESERVE_PORTS"
            for _pp in "${_pres_list[@]}"; do
                _pp="${_pp//[[:space:]]/}"
                if [[ "$_pp" =~ ^[0-9]{1,5}(/(tcp|udp))?$ ]]; then
                    _run_timed 15 ufw allow "$_pp" comment "Preserved Port (Logxal Safe Rule)" >/dev/null 2>&1 || true
                fi
            done
        fi

        _restore_ufw_snapshot() {
            local was_active="$1" bak_dir="$2"
            if [ "$was_active" = "true" ] && [ -d "$bak_dir" ]; then
                for _rf in user.rules user6.rules after.rules; do
                    if [ -f "${bak_dir}/${_rf}" ]; then
                        cp -p "${bak_dir}/${_rf}" "/etc/ufw/${_rf}" 2>/dev/null || true
                    fi
                done
                [ -f "${bak_dir}/default_ufw" ] && cp -p "${bak_dir}/default_ufw" /etc/default/ufw 2>/dev/null || true
                [ -f "${bak_dir}/ufw" ] && cp -p "${bak_dir}/ufw" /etc/default/ufw 2>/dev/null || true
                ufw reload >/dev/null 2>&1 || true
            else
                ufw disable >/dev/null 2>&1 || true
            fi
            rm -rf "$bak_dir" 2>/dev/null || true
        }

        # ARM 60-SECOND ROLLBACK TIMER (independent systemd unit when available so KillMode=control-group
        # on the parent harden unit cannot kill the anti-lockout rollback before restoring SSH access):
        ROLLBACK_SENTINEL="/run/logxal-ufw-rollback.$$.armed"
        : > "$ROLLBACK_SENTINEL" 2>/dev/null || ROLLBACK_SENTINEL="/tmp/logxal-ufw-rollback.$$.armed"
        : > "$ROLLBACK_SENTINEL" 2>/dev/null || true
        ROLLBACK_UNIT="logxal-ufw-rollback-$$"
        ROLLBACK_TIMER_ARMED=false
        ROLLBACK_PID=""
        if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ] \
            && [ -d /run/systemd/system ] \
            && command -v systemd-run >/dev/null 2>&1; then
            if systemd-run --no-block --collect --quiet "--unit=${ROLLBACK_UNIT}" --on-active=60s -- \
                /bin/sh -c 'if [ -f "$1" ]; then rm -f "$1" 2>/dev/null || true; if [ "$2" = "true" ] && [ -d "$3" ]; then for rf in user.rules user6.rules after.rules; do [ -f "$3/$rf" ] && cp -p "$3/$rf" "/etc/ufw/$rf" 2>/dev/null || true; done; [ -f "$3/ufw" ] && cp -p "$3/ufw" "/etc/default/ufw" 2>/dev/null || true; ufw reload >/dev/null 2>&1 || true; else ufw disable >/dev/null 2>&1 || true; fi; rm -rf "$3" 2>/dev/null || true; fi' _ "$ROLLBACK_SENTINEL" "$PRIOR_UFW_ACTIVE" "$UFW_BACKUP_DIR" >/dev/null 2>&1; then
                ROLLBACK_TIMER_ARMED=true
            fi
        fi
        if [ "$ROLLBACK_TIMER_ARMED" != "true" ]; then
            (
                sleep 60
                if [ -f "$ROLLBACK_SENTINEL" ]; then
                    rm -f "$ROLLBACK_SENTINEL" 2>/dev/null || true
                    _restore_ufw_snapshot "$PRIOR_UFW_ACTIVE" "$UFW_BACKUP_DIR"
                fi
            ) </dev/null >/dev/null 2>&1 &
            ROLLBACK_PID=$!
        fi

        # Enable UFW
        _run_timed 20 ufw --force enable >/dev/null 2>&1 || true

        # Connectivity probe: prefer configured Logxal backend API URL (works on strict-egress hosts),
        # then fall back to public HTTPS endpoints. Supports curl or Python3 urllib fallback.
        PROBE_TARGETS=()
        if [ -f /etc/logxal/config.env ]; then
            _API_URL=$(grep -E '^LOGXAL_API_URL=' /etc/logxal/config.env 2>/dev/null | head -n 1 | cut -d= -f2- | tr -d '"' | tr -d "'" || true)
            if [ -n "$_API_URL" ]; then
                PROBE_TARGETS+=("${_API_URL%/}/health" "${_API_URL}")
            fi
        fi
        PROBE_TARGETS+=("https://1.1.1.1" "https://8.8.8.8" "https://google.com")

        PROBE_SUCCESS=false
        for test_target in "${PROBE_TARGETS[@]}"; do
            if command -v curl >/dev/null 2>&1; then
                if _run_timed 8 curl -sS -o /dev/null --connect-timeout 3 --max-time 5 "$test_target" >/dev/null 2>&1; then
                    PROBE_SUCCESS=true
                    break
                fi
            elif command -v python3 >/dev/null 2>&1; then
                if _run_timed 8 python3 -c "import sys, urllib.request; urllib.request.urlopen(sys.argv[1], timeout=5)" "$test_target" >/dev/null 2>&1; then
                    PROBE_SUCCESS=true
                    break
                fi
            fi
        done

        # Verify UFW is active and explicitly allows EVERY detected SSH port before disarming rollback
        UFW_RULE_OK=true
        UFW_OUT=$(_run_timed 15 ufw status 2>&1 || true)
        if ! echo "$UFW_OUT" | grep -iq "status: active"; then
            UFW_RULE_OK=false
        else
            for _sp in "${SSH_PORTS[@]}"; do
                if ! echo "$UFW_OUT" | grep -Eq "(^|[[:space:]])${_sp}/tcp[[:space:]]+(ALLOW|LIMIT)"; then
                    UFW_RULE_OK=false
                    break
                fi
            done
        fi

        if [ "$PROBE_SUCCESS" = true ] && [ "$UFW_RULE_OK" = true ]; then
            # Success: Remove sentinel first (guarantees timer is a no-op even without stop/pkill), then clean up timer/PID
            rm -f "$ROLLBACK_SENTINEL" 2>/dev/null || true
            rm -rf "$UFW_BACKUP_DIR" 2>/dev/null || true
            if [ "$ROLLBACK_TIMER_ARMED" = "true" ] && command -v systemctl >/dev/null 2>&1; then
                systemctl stop "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" >/dev/null 2>&1 || true
            fi
            if [ -n "$ROLLBACK_PID" ]; then
                pkill -P "$ROLLBACK_PID" 2>/dev/null || true
                kill "$ROLLBACK_PID" 2>/dev/null || true
            fi
        else
            # Revert immediately to prior UFW state to prevent user lock-out or wiping existing firewall
            rm -f "$ROLLBACK_SENTINEL" 2>/dev/null || true
            _restore_ufw_snapshot "$PRIOR_UFW_ACTIVE" "$UFW_BACKUP_DIR"
            if [ "$ROLLBACK_TIMER_ARMED" = "true" ] && command -v systemctl >/dev/null 2>&1; then
                systemctl stop "${ROLLBACK_UNIT}.timer" "${ROLLBACK_UNIT}.service" >/dev/null 2>&1 || true
            fi
            if [ -n "$ROLLBACK_PID" ]; then
                pkill -P "$ROLLBACK_PID" 2>/dev/null || true
                kill "$ROLLBACK_PID" 2>/dev/null || true
            fi
            record_step_error "Connectivity or SSH rule verification failed after UFW enable. Firewall reverted safely."
        fi
    fi
fi

# Step 3: Swapfile Allocation (2GB with 0600, O_DIRECT anti-thrash, Btrfs NOCOW, single-dd guard & /etc/fstab persistence)
_dd_alloc_swapfile() {
    local fstype="$1"
    local dd_err=""
    rm -f /swapfile 2>/dev/null || true
    if [ "$fstype" = "btrfs" ]; then
        : > /swapfile 2>/dev/null || true
        if command -v chattr >/dev/null 2>&1; then
            chattr +C /swapfile 2>/dev/null || true
        fi
    fi
    # Prefer oflag=direct to keep page-cache footprint ~4 MB inside MemoryMax cgroup (LIVE-20 bounded to 90s)
    if dd_err=$(_run_timed 90 dd if=/dev/zero of=/swapfile bs=4M count=512 oflag=direct status=none 2>&1); then
        return 0
    fi
    # Fallback for filesystems/virtual block devices that reject O_DIRECT
    rm -f /swapfile 2>/dev/null || true
    if [ "$fstype" = "btrfs" ]; then
        : > /swapfile 2>/dev/null || true
        if command -v chattr >/dev/null 2>&1; then
            chattr +C /swapfile 2>/dev/null || true
        fi
    fi
    if dd_err=$(_run_timed 90 dd if=/dev/zero of=/swapfile bs=4M count=512 conv=fdatasync status=none 2>&1); then
        return 0
    fi
    SWAP_LAST_ERR="$dd_err"
    return 1
}

SWAP_TOTAL_KB=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
VIRT_TYPE=$(command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container 2>/dev/null || true)
AVAIL_MB=$(df -Pm / 2>/dev/null | tail -n 1 | awk '{print $4}' || echo 0)
if [ "$DO_SWAP" = true ] && [ -n "$SWAP_TOTAL_KB" ] && [ "$SWAP_TOTAL_KB" -eq 0 ] 2>/dev/null; then
    if [ "$VIRT_TYPE" = "openvz" ] || [ "$VIRT_TYPE" = "lxc" ] || [ "$VIRT_TYPE" = "lxc-libvirt" ]; then
        record_step_error "Cannot allocate a swapfile inside ${VIRT_TYPE} container virtualization."
    elif [ -z "$AVAIL_MB" ] || ! [ "$AVAIL_MB" -ge 3584 ] 2>/dev/null; then
        record_step_error "Insufficient free disk space (${AVAIL_MB:-0} MB free; at least 3584 MB required to safely allocate a 2 GB swapfile)."
    else
        # Clean up any stale/partial inactive /swapfile left behind by an earlier aborted run
        if [ -e /swapfile ] && ! swapon --show 2>/dev/null | grep -q '/swapfile'; then
            rm -f /swapfile 2>/dev/null || true
        fi

        ROOT_FSTYPE=$(stat -f -c '%T' / 2>/dev/null || df -T / 2>/dev/null | tail -n 1 | awk '{print $2}' || echo "unknown")
        USED_DD=false
        SWAP_LAST_ERR=""

        if [ ! -f /swapfile ]; then
            if [ "$ROOT_FSTYPE" = "btrfs" ]; then
                # Btrfs swapfiles require NOCOW + zero-filled extents (fallocate fails swapon)
                USED_DD=true
                _dd_alloc_swapfile "$ROOT_FSTYPE" || true
            elif ! _run_timed 30 fallocate -l 2G /swapfile 2>/dev/null; then
                USED_DD=true
                _dd_alloc_swapfile "$ROOT_FSTYPE" || true
            fi
        fi

        if [ ! -f /swapfile ]; then
            record_step_error "Failed to create /swapfile${SWAP_LAST_ERR:+: ${SWAP_LAST_ERR}}"
        else
            chmod 600 /swapfile 2>/dev/null || true
            MKSWAP_ERR=""
            SWAPON_ERR=""
            MKSWAP_ERR=$(_run_timed 30 mkswap /swapfile 2>&1 >/dev/null) || true
            if ! SWAPON_ERR=$(_run_timed 30 swapon /swapfile 2>&1); then
                if [ "$USED_DD" = false ]; then
                    # Sparse/fallocate swapfile fallback (e.g. XFS/Btrfs): recreate non-sparse with dd once
                    USED_DD=true
                    if _dd_alloc_swapfile "$ROOT_FSTYPE"; then
                        chmod 600 /swapfile 2>/dev/null || true
                        MKSWAP_ERR=$(_run_timed 30 mkswap /swapfile 2>&1 >/dev/null) || true
                        if ! SWAPON_ERR=$(_run_timed 30 swapon /swapfile 2>&1); then
                            rm -f /swapfile 2>/dev/null || true
                            record_step_error "Failed to activate /swapfile with swapon: ${SWAPON_ERR:-${MKSWAP_ERR:-unknown error}}"
                        fi
                    else
                        rm -f /swapfile 2>/dev/null || true
                        record_step_error "Failed to recreate non-sparse /swapfile${SWAP_LAST_ERR:+: ${SWAP_LAST_ERR}}"
                    fi
                else
                    rm -f /swapfile 2>/dev/null || true
                    record_step_error "Failed to activate /swapfile with swapon: ${SWAPON_ERR:-${MKSWAP_ERR:-unknown error}}"
                fi
            fi
            if swapon --show 2>/dev/null | grep -q '/swapfile'; then
                if [ -f /etc/fstab ] && ! grep -q '/swapfile' /etc/fstab; then
                    echo '/swapfile none swap sw 0 0' >> /etc/fstab
                fi
            fi
        fi
    fi
fi

# Step 4: fail2ban Brute-Force Protection (supports journald-only hosts like Ubuntu 24.04)
if [ "$DO_FAIL2BAN" = true ]; then
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        if command -v apt-get >/dev/null 2>&1; then
            _apt_update || true
            _apt_install fail2ban python3-systemd || _apt_install fail2ban || true
        elif command -v dnf >/dev/null 2>&1; then
            _run_timed 180 dnf install -y -q fail2ban >/dev/null 2>&1 || true
        fi
    elif command -v apt-get >/dev/null 2>&1 && [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ]; then
        if ! python3 -c "import systemd.journal" >/dev/null 2>&1; then
            _apt_update || true
            _apt_install python3-systemd || true
        fi
    fi
    if ! command -v fail2ban-client >/dev/null 2>&1; then
        record_step_error "Failed to install fail2ban on this host."
    else
        # Always configure logxal-sshd.conf for detected SSH ports (and backend=systemd on journald-only hosts)
        mkdir -p /etc/fail2ban/jail.d 2>/dev/null || true
        _F2B_PORTS=$(IFS=,; echo "${SSH_PORTS[*]}")
        if [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ]; then
            cat > /etc/fail2ban/jail.d/logxal-sshd.conf <<JAILEOF
[sshd]
enabled = true
backend = systemd
port = ${_F2B_PORTS}
JAILEOF
        else
            cat > /etc/fail2ban/jail.d/logxal-sshd.conf <<JAILEOF
[sshd]
enabled = true
port = ${_F2B_PORTS}
JAILEOF
        fi
        if command -v systemctl >/dev/null 2>&1; then
            _run_timed 30 systemctl enable --now fail2ban >/dev/null 2>&1 || _run_timed 30 systemctl restart fail2ban >/dev/null 2>&1 || true
            if ! _run_timed 10 systemctl is-active --quiet fail2ban 2>/dev/null; then
                record_step_error "fail2ban was installed but failed to start. Check journalctl -u fail2ban."
            fi
        fi
    fi
fi

# Step 5: Automated Security Updates (with explicit verification)
if [ "$DO_UPDATES" = true ]; then
    export DEBIAN_FRONTEND=noninteractive
    if command -v apt-get >/dev/null 2>&1; then
        if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
            _apt_update || true
            _apt_install unattended-upgrades || true
        fi
        if ! dpkg -s unattended-upgrades >/dev/null 2>&1; then
            record_step_error "Failed to install unattended-upgrades package."
        else
            if [ -d /etc/apt/apt.conf.d ] && [ ! -f /etc/apt/apt.conf.d/20auto-upgrades ]; then
                cat > /etc/apt/apt.conf.d/20auto-upgrades <<'AUTOEOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
AUTOEOF
            fi
            if command -v systemctl >/dev/null 2>&1; then
                _run_timed 30 systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
                if ! _run_timed 10 systemctl is-active --quiet unattended-upgrades 2>/dev/null && ! _run_timed 10 systemctl is-enabled --quiet unattended-upgrades 2>/dev/null; then
                    record_step_error "unattended-upgrades installed but service failed to enable/start."
                fi
            fi
        fi
    elif command -v dnf >/dev/null 2>&1; then
        _run_timed 180 dnf install -y -q dnf-automatic >/dev/null 2>&1 || true
        if command -v systemctl >/dev/null 2>&1; then
            _run_timed 30 systemctl enable --now dnf-automatic.timer >/dev/null 2>&1 || true
            if ! _run_timed 10 systemctl is-active --quiet dnf-automatic.timer 2>/dev/null && ! _run_timed 10 systemctl is-enabled --quiet dnf-automatic.timer 2>/dev/null; then
                record_step_error "dnf-automatic installed but dnf-automatic.timer failed to enable/start."
            fi
        fi
    else
        record_step_error "Unsupported package manager for automated security updates."
    fi
fi

# Step 6: Verification Re-Audit & Output Fresh JSON (even on partial failure so dashboard reflects completed steps)
if [ -f "$AUDIT_SCRIPT" ]; then
    _run_timed 45 bash "$AUDIT_SCRIPT" --security-only --json || true
else
    echo "{\"status\": \"ok\", \"message\": \"Hardening executed\"}"
fi

if [ ${#STEP_ERRORS[@]} -gt 0 ]; then
    exit 1
fi
exit 0
