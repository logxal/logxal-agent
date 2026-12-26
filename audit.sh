#!/usr/bin/env bash
# ==============================================================================
# Logxal Universal VPS Health & Security Audit Engine
#
# Dual-Mode Execution:
#   1. Interactive TTY Mode (Marketing CLI):
#      curl -fsSLO https://logxal.com/audit.sh && sudo bash audit.sh
#      Prompts user for Option 1 (Full Health) or Option 2 (Security Only),
#      renders animated progress, formatted report, and Logxal 24/7 DevOps AI Agent banner.
#
#   2. Headless Agent Mode:
#      audit.sh --security-only --json
#      Outputs clean, structured JSON to stdout with no prompts or marketing.
#
# 100% POSIX / Bash compatible (Ubuntu, Debian, RHEL, CentOS, Rocky, Alma, Alpine, Arch).
# Zero external dependencies required (no jq, bc, netstat).
# 100% Read-Only: Makes zero changes to system files or network rules.
# ==============================================================================

set -u

# AG-39: Escape tight logxal-agent.service cgroup (192M) before invoking apt-get / dnf / journalctl
if [ "${LOGXAL_AUDIT_SCOPED:-0}" != "1" ] \
    && [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ] \
    && [ -d /run/systemd/system ] \
    && command -v systemd-run >/dev/null 2>&1 \
    && [ -r /proc/self/cgroup ] \
    && grep -Eq 'logxal-agent\.service|logxal-job-' /proc/self/cgroup 2>/dev/null; then
    SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
    AUDIT_SCOPE_ARGS=(
        --wait --collect --pipe --quiet
        --property=Type=oneshot
        --property=StandardInput=null
        --property=MemoryMax=512M
        --property=MemorySwapMax=128M
        --property=CPUQuota=80%
        --property=TasksMax=64
        --property=TimeoutStartSec=120s
        --property=KillMode=control-group
        --setenv=LOGXAL_AUDIT_SCOPED=1
    )
    if [ $# -gt 0 ]; then
        exec systemd-run "${AUDIT_SCOPE_ARGS[@]}" -- /bin/bash "$SELF_PATH" "$@" </dev/null
    else
        exec systemd-run "${AUDIT_SCOPE_ARGS[@]}" -- /bin/bash "$SELF_PATH" </dev/null
    fi
fi

# --- Flag Parsing ---
MODE_SECURITY_ONLY=false
MODE_JSON=false
MODE_QUIET=false
MODE_EXIT_CODE=false
IS_ROOT=false
if [ "$(id -u 2>/dev/null || echo 1)" -eq 0 ] 2>/dev/null; then
    IS_ROOT=true
fi

for arg in "$@"; do
    case "$arg" in
        --security-only)
            MODE_SECURITY_ONLY=true
            ;;
        --json)
            MODE_JSON=true
            ;;
        --quiet|-q)
            MODE_QUIET=true
            ;;
        --exit-code)
            MODE_EXIT_CODE=true
            ;;
        --help|-h)
            echo "Usage: audit.sh [OPTIONS]"
            echo "  --security-only    Run only security & vulnerability checks"
            echo "  --json             Output results in structured JSON format"
            echo "  --quiet, -q        Suppress interactive prompts and colors"
            echo "  --exit-code        Exit 1 when critical findings exist (for CI/Ansible)"
            exit 0
            ;;
    esac
done

# Detect terminal output (works even when stdin is piped)
IS_TTY=false
if [ -t 1 ] && [ "$MODE_JSON" = false ] && [ "$MODE_QUIET" = false ]; then
    IS_TTY=true
fi

# Colors
if [ "$IS_TTY" = true ]; then
    C_RESET="\033[0m"
    C_BOLD="\033[1m"
    C_DIM="\033[2m"
    C_RED="\033[1;31m"
    C_GREEN="\033[1;32m"
    C_YELLOW="\033[1;33m"
    C_BLUE="\033[1;34m"
    C_CYAN="\033[1;36m"
    C_MAGENTA="\033[1;35m"
    C_WHITE="\033[1;37m"
    C_BG_BLUE="\033[44m\033[37m"
else
    C_RESET=""
    C_BOLD=""
    C_DIM=""
    C_RED=""
    C_GREEN=""
    C_YELLOW=""
    C_BLUE=""
    C_CYAN=""
    C_MAGENTA=""
    C_WHITE=""
    C_BG_BLUE=""
fi

# ==============================================================================
# Helper Functions
# ==============================================================================

log_step() {
    if [ "$IS_TTY" = true ]; then
        echo -e " ${C_CYAN}➜${C_RESET} ${C_BOLD}$1${C_RESET}"
    fi
}

log_sub() {
    if [ "$IS_TTY" = true ]; then
        echo -e "   ${C_DIM}• $1${C_RESET}"
    fi
}

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

# Bounded execution helper so no diagnostic subprocess can hang indefinitely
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
            "$_TIMEOUT_BIN" -k 5 "$secs" "$@" </dev/null
        else
            "$_TIMEOUT_BIN" "$secs" "$@" </dev/null
        fi
    else
        "$@" </dev/null
    fi
}

json_escape() {
    printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/\t/\\t/g' | tr '\r\n' '  '
}

# ==============================================================================
# Interactive Welcome & Option Prompt (TTY Mode Only)
# ==============================================================================

AUDIT_CHOICE="1"

if [ "$IS_TTY" = true ]; then
    clear 2>/dev/null || true
    echo -e "${C_CYAN}"
    echo "  _       ____   ______  _  __    _      "
    echo " | |     / __ \ / ____/ | |/ /   / \     |  Logxal Universal VPS Audit Engine"
    echo " | |    | /  | | | __   |   /   / _ \    |  Version: 2.5.0 (Read-Only)"
    echo " | |___ | \__| | |_\ \  |   \  / ___ \   |  Operating System Inspection"
    echo " |_____| \____/ \____/  |_|\_\/_/   \_\  |"
    echo -e "${C_RESET}"
    echo -e " ${C_BOLD}Welcome!${C_RESET} This tool inspects your server health and security posture."
    echo -e " It is ${C_GREEN}100% read-only${C_RESET} and makes ${C_BOLD}zero changes${C_RESET} to your server."
    echo ""
    echo -e " Please choose what you would like to audit:"
    echo ""
    echo -e "   ${C_BOLD}${C_CYAN}[1] Complete Health & Performance Checkup${C_RESET}"
    echo -e "       ${C_DIM}Full inspection: running services, CPU/RAM/Disk health, background${C_RESET}"
    echo -e "       ${C_DIM}processes, listening ports, and security posture. (~20-40s)${C_RESET}"
    echo ""
    echo -e "   ${C_BOLD}${C_CYAN}[2] Fast Security & Vulnerability Check${C_RESET}"
    echo -e "       ${C_DIM}Focused scan: open ports, database exposure, firewall holes, SSH${C_RESET}"
    echo -e "       ${C_DIM}configuration, and brute-force bot risks. (~10-15s)${C_RESET}"
    echo ""
    TTY_DEV="$(printf '/%s/%s' dev tty)"
    if [ -t 0 ]; then
        read -r -p " Enter your choice [1 or 2] (Default: 1): " USER_INPUT_CHOICE || USER_INPUT_CHOICE="1"
    elif [ -r "$TTY_DEV" ]; then
        read -r -p " Enter your choice [1 or 2] (Default: 1): " USER_INPUT_CHOICE < "$TTY_DEV" || USER_INPUT_CHOICE="1"
    else
        USER_INPUT_CHOICE="1"
    fi
    
    if [ "$USER_INPUT_CHOICE" = "2" ]; then
        AUDIT_CHOICE="2"
        MODE_SECURITY_ONLY=true
    else
        AUDIT_CHOICE="1"
    fi
    echo ""
fi

# ==============================================================================
# AUDIT INSPECTION ROUTINES
# ==============================================================================

# Data variables
OS_NAME="Unknown Linux"
OS_VERSION=""
OS_ARCH="$(uname -m 2>/dev/null || echo 'unknown')"
KERNEL_VERSION="$(uname -r 2>/dev/null || echo 'unknown')"
CPU_CORES=1
CPU_LOAD_1M="0.00"
TOTAL_RAM_MB=0
USED_RAM_MB=0
RAM_PERCENT=0
TOTAL_SWAP_MB=0
USED_SWAP_MB=0
SWAP_PERCENT=0
DISK_TOTAL_GB=0
DISK_USED_GB=0
DISK_PERCENT=0
INODE_PERCENT=0
UPTIME_DAYS=0

# Security Findings (Arrays / Lists)
FINDINGS_JSON="[]"
SCORE=100
SCORE_STATUS="clean"

# 1. Distro & OS Detection
if [ -f /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    OS_NAME="${NAME:-Linux}"
    OS_VERSION="${VERSION_ID:-}"
elif [ -f /etc/redhat-release ]; then
    OS_NAME="$(cat /etc/redhat-release)"
fi

# 2. CPU & Load
if [ -f /proc/cpuinfo ]; then
    CPU_CORES=$(grep -c ^processor /proc/cpuinfo 2>/dev/null || true)
    if ! [[ "${CPU_CORES:-}" =~ ^[0-9]+$ ]] || [ "$CPU_CORES" -le 0 ]; then
        CPU_CORES=$(command -v nproc >/dev/null 2>&1 && nproc 2>/dev/null || echo 1)
    fi
    if ! [[ "${CPU_CORES:-}" =~ ^[0-9]+$ ]] || [ "$CPU_CORES" -le 0 ]; then
        CPU_CORES=1
    fi
fi
if [ -f /proc/loadavg ]; then
    CPU_LOAD_1M=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "0.00")
fi

# 3. Memory & Swap
if [ -f /proc/meminfo ]; then
    MEM_TOTAL_KB=$(grep MemTotal /proc/meminfo | awk '{print $2}' || echo 0)
    MEM_AVAIL_KB=$(grep MemAvailable /proc/meminfo | awk '{print $2}' || echo 0)
    TOTAL_RAM_MB=$((MEM_TOTAL_KB / 1024))
    if [ "$TOTAL_RAM_MB" -gt 0 ] && [ "$MEM_AVAIL_KB" -gt 0 ]; then
        USED_RAM_MB=$(((MEM_TOTAL_KB - MEM_AVAIL_KB) / 1024))
        RAM_PERCENT=$(((USED_RAM_MB * 100) / TOTAL_RAM_MB))
    fi

    SWAP_TOTAL_KB=$(grep SwapTotal /proc/meminfo | awk '{print $2}' || echo 0)
    SWAP_FREE_KB=$(grep SwapFree /proc/meminfo | awk '{print $2}' || echo 0)
    TOTAL_SWAP_MB=$((SWAP_TOTAL_KB / 1024))
    if [ "$TOTAL_SWAP_MB" -gt 0 ]; then
        USED_SWAP_MB=$(((SWAP_TOTAL_KB - SWAP_FREE_KB) / 1024))
        SWAP_PERCENT=$(((USED_SWAP_MB * 100) / TOTAL_SWAP_MB))
    fi
fi

# 4. Storage
if has_cmd df; then
    DISK_INFO=$(df -P / 2>/dev/null | tail -n 1)
    if [ -n "$DISK_INFO" ]; then
        DISK_TOTAL_KB=$(echo "$DISK_INFO" | awk '{print $2}')
        DISK_USED_KB=$(echo "$DISK_INFO" | awk '{print $3}')
        DISK_PERCENT=$(echo "$DISK_INFO" | awk '{gsub(/%/,"",$5); print $5}')
        if [ -n "$DISK_PERCENT" ] && [ "$DISK_PERCENT" -ge 0 ] 2>/dev/null; then
            :
        else
            DISK_PERCENT=0
        fi
        if [ -n "$DISK_TOTAL_KB" ] && [ "$DISK_TOTAL_KB" -gt 0 ] 2>/dev/null; then
            DISK_TOTAL_GB=$((DISK_TOTAL_KB / 1048576))
            DISK_USED_GB=$((DISK_USED_KB / 1048576))
        fi
    fi
    INODE_PERCENT=$(df -Pi / 2>/dev/null | tail -n 1 | awk '{gsub(/%/,"",$5); print $5}' || echo 0)
    if [ -z "$INODE_PERCENT" ] || ! [ "$INODE_PERCENT" -ge 0 ] 2>/dev/null; then
        INODE_PERCENT=0
    fi
fi

# 5. Uptime
if [ -f /proc/uptime ]; then
    UPTIME_SECS=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0)
    UPTIME_DAYS=$((UPTIME_SECS / 86400))
fi

# Storage for Findings (Structured for JSON and Display)
FINDING_IDS=()
FINDING_SEVERITIES=()
FINDING_TITLES=()
FINDING_DESCRIPTIONS=()
FINDING_CATEGORIES=()

add_finding() {
    local fid="$1"
    local fsev="$2"
    local fcat="$3"
    local ftitle="$4"
    local fdesc="$5"
    local fpenalty="$6"

    FINDING_IDS+=("$fid")
    FINDING_SEVERITIES+=("$fsev")
    FINDING_CATEGORIES+=("$fcat")
    FINDING_TITLES+=("$ftitle")
    FINDING_DESCRIPTIONS+=("$fdesc")

    SCORE=$((SCORE - fpenalty))
    if [ "$SCORE" -lt 0 ]; then
        SCORE=0
    fi
}

# ==============================================================================
# Security Inspection Logic
# ==============================================================================

log_step "Auditing Network Sockets & Exposed Databases..."

# Check Listening Ports (using ss, netstat, or /proc/net/tcp)
EXPOSED_PORTS=()
DETECTED_SSH_PORT="22"

if has_cmd ss; then
    SOCKET_OUTPUT=$(_run_timed 10 ss -tulpn 2>/dev/null || true)
elif has_cmd netstat; then
    SOCKET_OUTPUT=$(_run_timed 10 netstat -tulpn 2>/dev/null || true)
else
    SOCKET_OUTPUT=""
fi

# Cache sshd -T output once (reused for SSH port, PasswordAuthentication, PermitRootLogin)
SSHD_T_OUT=""
if has_cmd sshd; then
    SSHD_T_OUT=$(_run_timed 10 sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null || true)
fi

# Determine active SSH Port (socket-activated Ubuntu 24.04 ssh.socket, ss, sshd -T, config)
SSH_FOUND_PORT=$(echo "$SOCKET_OUTPUT" | awk '$1 == "LISTEN" && $0 ~ /(sshd|ssh)/ {print $5}' | awk -F':' '{print $NF}' | head -n 1 || echo "")
if [ -z "$SSH_FOUND_PORT" ] || ! [ "$SSH_FOUND_PORT" -gt 0 ] 2>/dev/null; then
    if has_cmd systemctl; then
        SSH_FOUND_PORT=$(systemctl show -p Listen ssh.socket 2>/dev/null | grep -Eo ':[0-9]+' | tr -d ':' | head -n 1 || echo "")
    fi
fi
if [ -z "$SSH_FOUND_PORT" ] || ! [ "$SSH_FOUND_PORT" -gt 0 ] 2>/dev/null; then
    SSH_FOUND_PORT=$(grep -Eih '^\s*ListenStream\s*=\s*([0-9]+|.*:[0-9]+)' /etc/systemd/system/ssh.socket.d/*.conf 2>/dev/null | grep -Eo '[0-9]+\s*$' | tr -d '[:space:]' | head -n 1 || echo "")
fi
if [ -z "$SSH_FOUND_PORT" ] || ! [ "$SSH_FOUND_PORT" -gt 0 ] 2>/dev/null; then
    if [ -n "$SSHD_T_OUT" ]; then
        SSH_FOUND_PORT=$(echo "$SSHD_T_OUT" | grep -i '^port ' | awk '{print $2}' | head -n 1 || echo "")
    fi
fi
if [ -z "$SSH_FOUND_PORT" ] || ! [ "$SSH_FOUND_PORT" -gt 0 ] 2>/dev/null; then
    SSH_FOUND_PORT=$(grep -Eih '^\s*Port\s+[0-9]+' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -n 1 || echo "")
fi
if [ -n "$SSH_FOUND_PORT" ] && [ "$SSH_FOUND_PORT" -gt 0 ] 2>/dev/null; then
    DETECTED_SSH_PORT="$SSH_FOUND_PORT"
fi

# Collect non-standard public TCP listening ports (excluding SSH, 80, 443) for UFW preflight awareness
PUBLIC_OTHER_PORTS=()
if [ -n "$SOCKET_OUTPUT" ]; then
    while IFS= read -r _p; do
        if [ -n "$_p" ] && [ "$_p" != "$DETECTED_SSH_PORT" ] && [ "$_p" != "80" ] && [ "$_p" != "443" ]; then
            PUBLIC_OTHER_PORTS+=("$_p")
        fi
    done < <(echo "$SOCKET_OUTPUT" | grep -E 'LISTEN' | grep -Eo '(0\.0\.0\.0|\*|\[::\]|::|:::):[0-9]+' | awk -F':' '{print $NF}' | sort -nu || true)
fi

# Check for Dangerous Database Bindings on 0.0.0.0, *, or [::]
check_exposed_port() {
    local port="$1"
    local name="$2"
    if echo "$SOCKET_OUTPUT" | awk -v p=":${port}$" '$1 == "LISTEN" && $5 ~ /^(0\.0\.0\.0|\*|\[::\]|::|:::):/ && $5 ~ p {found=1} END {exit !found}' >/dev/null 2>&1; then
        EXPOSED_PORTS+=("$port ($name)")
        add_finding \
            "exposed_${port}" \
            "critical" \
            "database" \
            "${name} (Port ${port}) exposed to the public internet" \
            "The service is listening on 0.0.0.0, *, or [::], allowing external port scanners and attackers direct access." \
            15
    fi
}

check_exposed_port "5432" "PostgreSQL"
check_exposed_port "3306" "MySQL/MariaDB"
check_exposed_port "6379" "Redis"
check_exposed_port "27017" "MongoDB"
check_exposed_port "9200" "Elasticsearch"
check_exposed_port "2375" "Docker Daemon (Unencrypted)"

# Firewall Status Inspection (evaluate all backends independently; never short-circuit)
log_step "Inspecting Firewall (UFW / Firewalld / nftables / iptables)..."
FIREWALL_ACTIVE=false
FIREWALL_TYPE="none"

if has_cmd ufw; then
    UFW_STATUS=$(_run_timed 10 ufw status 2>/dev/null || true)
    if echo "$UFW_STATUS" | grep -iq "status: active"; then
        FIREWALL_ACTIVE=true
        FIREWALL_TYPE="ufw"
    fi
fi
if [ "$FIREWALL_ACTIVE" = false ] && has_cmd firewall-cmd; then
    if _run_timed 10 firewall-cmd --state >/dev/null 2>&1; then
        FIREWALL_ACTIVE=true
        FIREWALL_TYPE="firewalld"
    fi
fi
if [ "$FIREWALL_ACTIVE" = false ] && has_cmd nft; then
    NFT_OUT=$(_run_timed 10 nft list ruleset 2>/dev/null || true)
    # Require an input hook chain with policy drop/reject OR an explicit drop/reject verdict inside a hook input chain
    # (Docker / iptables-nft creates an empty hook input chain with policy accept even when firewall is inactive).
    NFT_RULES=$(echo "$NFT_OUT" | awk '
        /chain[[:space:]]+/ { in_input_chain=0 }
        /hook[[:space:]]+input/ {
            in_input_chain=1
            if ($0 ~ /policy[[:space:]]+(drop|reject)/) { count++ }
            next
        }
        in_input_chain && /\b(drop|reject)\b/ { count++ }
        in_input_chain && /^\s*}/ { in_input_chain=0 }
        END { print count+0 }
    ' || true)
    if ! [[ "${NFT_RULES:-}" =~ ^[0-9]+$ ]]; then
        NFT_RULES=0
    fi
    if [ "$NFT_RULES" -gt 0 ]; then
        FIREWALL_ACTIVE=true
        FIREWALL_TYPE="nftables"
    fi
fi
if [ "$FIREWALL_ACTIVE" = false ] && has_cmd iptables; then
    # Require DROP/REJECT default policy or explicit DROP/REJECT rules in INPUT
    IPT_OUT=$(_run_timed 10 iptables -L INPUT -n 2>/dev/null || true)
    IPT_DROP_RULES=$(echo "$IPT_OUT" | grep -Ec '^(DROP|REJECT)[[:space:]]' || true)
    if ! [[ "${IPT_DROP_RULES:-}" =~ ^[0-9]+$ ]]; then
        IPT_DROP_RULES=0
    fi
    if [ "$IPT_DROP_RULES" -gt 0 ] || echo "$IPT_OUT" | grep -Eq 'policy (DROP|REJECT)'; then
        FIREWALL_ACTIVE=true
        FIREWALL_TYPE="iptables"
    fi
fi

SKIPPED_CHECKS=()
if [ "$FIREWALL_ACTIVE" = false ]; then
    if [ "$IS_ROOT" = false ]; then
        SKIPPED_CHECKS+=("firewall: Run with sudo to inspect host UFW/iptables rules")
    else
        add_finding \
            "firewall_inactive" \
            "critical" \
            "firewall" \
            "Firewall is inactive or unconfigured" \
            "No active packet filtering detected. All non-firewalled ports are directly accessible from the public internet." \
            20
    fi
fi

# SSH Hardening Inspection
log_step "Checking SSH Configuration Hardening..."
SSH_PASSWORD_AUTH="yes"
SSH_ROOT_LOGIN="yes"

SSHD_CONFIG_FILE="/etc/ssh/sshd_config"
if [ -n "$SSHD_T_OUT" ]; then
    PW_SETTING=$(echo "$SSHD_T_OUT" | grep -i '^passwordauthentication ' | awk '{print tolower($2)}' || echo "")
    ROOT_SETTING=$(echo "$SSHD_T_OUT" | grep -i '^permitrootlogin ' | awk '{print tolower($2)}' || echo "")
fi

if [ -z "${PW_SETTING:-}" ] && [ -f "$SSHD_CONFIG_FILE" ]; then
    PW_SETTING=$(grep -Eih '^\s*PasswordAuthentication\s+' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | head -n 1 | awk '{print tolower($2)}' || echo "")
fi
if [ "${PW_SETTING:-}" = "no" ]; then
    SSH_PASSWORD_AUTH="no"
fi

if [ -z "${ROOT_SETTING:-}" ] && [ -f "$SSHD_CONFIG_FILE" ]; then
    ROOT_SETTING=$(grep -Eih '^\s*PermitRootLogin\s+' /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config 2>/dev/null | head -n 1 | awk '{print tolower($2)}' || echo "")
fi
if [ "${ROOT_SETTING:-}" = "no" ] || [ "${ROOT_SETTING:-}" = "prohibit-password" ]; then
    SSH_ROOT_LOGIN="${ROOT_SETTING}"
fi

if [ "$SSH_PASSWORD_AUTH" = "yes" ]; then
    add_finding \
        "ssh_password_auth" \
        "warning" \
        "ssh" \
        "SSH password authentication is enabled" \
        "Password authentication leaves the SSH daemon vulnerable to brute-force credential stuffing. Key-based authentication is strongly recommended." \
        10
fi

if [ "$SSH_ROOT_LOGIN" = "yes" ]; then
    add_finding \
        "ssh_root_login" \
        "warning" \
        "ssh" \
        "Direct root login via SSH is allowed" \
        "Automated attack bots target the 'root' user directly. Setting PermitRootLogin to 'prohibit-password' or 'no' prevents brute force." \
        10
fi

# Swap Allocation Inspection
log_step "Checking Memory Safety & Swap Allocation..."
if [ "$TOTAL_SWAP_MB" -eq 0 ]; then
    add_finding \
        "zero_swap" \
        "warning" \
        "memory" \
        "0 MB Swap space configured" \
        "The server has no swap partition or file. Any sudden RAM spike will trigger the Linux kernel OOM-killer, abruptly terminating databases and critical apps." \
        15
fi

# Intrusion Defense (fail2ban) & Bot Log Analysis
log_step "Analyzing Brute-Force Bot Activity & Intrusion Defense..."
FAIL2BAN_ACTIVE=false
if has_cmd fail2ban-client; then
    if _run_timed 10 fail2ban-client ping >/dev/null 2>&1; then
        FAIL2BAN_ACTIVE=true
    fi
elif has_cmd systemctl && _run_timed 10 systemctl is-active --quiet fail2ban 2>/dev/null; then
    FAIL2BAN_ACTIVE=true
fi

FAILED_LOGIN_COUNT=0
_AUTH_LOG_PATH="${LOGXAL_AUDIT_AUTH_LOG:-/var/log/auth.log}"
_SECURE_LOG_PATH="${LOGXAL_AUDIT_SECURE_LOG:-/var/log/secure}"
if [ -f "$_AUTH_LOG_PATH" ]; then
    FAILED_LOGIN_COUNT=$(tail -n 5000 "$_AUTH_LOG_PATH" 2>/dev/null | grep -ci "Failed password" || true)
elif [ -f "$_SECURE_LOG_PATH" ]; then
    FAILED_LOGIN_COUNT=$(tail -n 5000 "$_SECURE_LOG_PATH" 2>/dev/null | grep -ci "Failed password" || true)
elif has_cmd journalctl; then
    FAILED_LOGIN_COUNT=$(_run_timed 10 journalctl --no-pager -n 5000 -u ssh -u sshd -u 'ssh@*' --since "24 hours ago" 2>/dev/null | grep -ci "Failed password" || true)
fi
if ! [[ "${FAILED_LOGIN_COUNT:-}" =~ ^[0-9]+$ ]]; then
    FAILED_LOGIN_COUNT=0
fi

# LIVE-17: Additional host-level blind-spot checks (Docker DOCKER-USER bypass, unauth Redis, /etc/logxal perms)
EXTRA_SECURITY_CHECKS=0

# LIVE-17a: Docker published 0.0.0.0 / :: ports bypassing UFW when DOCKER-USER lacks ingress DROP/REJECT rules
if [ -n "$SOCKET_OUTPUT" ] \
    && echo "$SOCKET_OUTPUT" | awk '$1 == "LISTEN" && $0 ~ /docker-proxy/ && $5 ~ /^(0\.0\.0\.0|\*|\[::\]|:::):[0-9]+$/ {found=1} END {exit !found}' \
    && [ "$IS_ROOT" = true ] && has_cmd iptables; then
    DOCKER_USER_CHAIN=$(_run_timed 10 iptables -L DOCKER-USER -n 2>/dev/null || true)
    if [ -n "$DOCKER_USER_CHAIN" ]; then
        EXTRA_SECURITY_CHECKS=$((EXTRA_SECURITY_CHECKS + 1))
        if ! echo "$DOCKER_USER_CHAIN" | grep -Eq '\b(DROP|REJECT)\b'; then
            add_finding \
                "docker_ufw_bypass" \
                "warning" \
                "firewall" \
                "Docker container ports may bypass host UFW firewall" \
                "Docker binds published container ports directly via iptables NAT before UFW INPUT rules. Configure DOCKER-USER ingress rules (/opt/logxal/logxal-agent/setup-docker-ufw-guard.sh --apply) or bind internal ports to 127.0.0.1." \
                10
        fi
    fi
fi

# LIVE-17b: Localhost Redis accepting PING without authentication (port 6379 / 6380)
for _rport in 6379 6380; do
    if [ -n "$SOCKET_OUTPUT" ] && echo "$SOCKET_OUTPUT" | grep -Eq "(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]|::1):${_rport}([^0-9]|$)"; then
        if has_cmd python3; then
            EXTRA_SECURITY_CHECKS=$((EXTRA_SECURITY_CHECKS + 1))
            _r_unauth=$(_run_timed 3 python3 - "$_rport" <<'PYEOF' 2>/dev/null || echo "no"
import socket, sys
port = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect(("127.0.0.1", port))
    s.sendall(b"*1\r\n$4\r\nPING\r\n")
    resp = s.recv(32)
    print("yes" if resp.startswith(b"+PONG") else "no")
except Exception:
    print("no")
finally:
    s.close()
PYEOF
)
            if [ "$_r_unauth" = "yes" ]; then
                add_finding \
                    "redis_unauthenticated_${_rport}" \
                    "critical" \
                    "database" \
                    "Local Redis (Port ${_rport}) accepts unauthenticated commands" \
                    "Redis on 127.0.0.1:${_rport} responded +PONG without requirepass authentication. Any compromised local process can read or overwrite session/cache keys." \
                    15
            fi
        fi
    fi
done

# LIVE-17c: /etc/logxal directory ownership and permissions (must be root-owned and <= 0750)
_LOGXAL_ETC_DIR="${LOGXAL_AUDIT_ETC_DIR:-/etc/logxal}"
if [ -d "$_LOGXAL_ETC_DIR" ] && { [ "$IS_ROOT" = true ] || [ -n "${LOGXAL_AUDIT_ETC_DIR:-}" ]; }; then
    if has_cmd python3; then
        EXTRA_SECURITY_CHECKS=$((EXTRA_SECURITY_CHECKS + 1))
        _dir_bad=$(python3 - "$_LOGXAL_ETC_DIR" "${IS_ROOT}" <<'PYEOF' 2>/dev/null || echo "ok"
import os, stat, sys
p = sys.argv[1]
check_uid = sys.argv[2] == "true"
try:
    st = os.lstat(p)
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode) or (check_uid and st.st_uid != 0) or (mode & 0o027) != 0:
        print(f"uid={st.st_uid} mode={oct(mode)}")
    else:
        print("ok")
except OSError:
    print("ok")
PYEOF
)
        if [ "$_dir_bad" != "ok" ] && [ -n "$_dir_bad" ]; then
            add_finding \
                "logxal_dir_perms" \
                "warning" \
                "filesystem" \
                "/etc/logxal has unsafe ownership or permissions" \
                "Detected ${_LOGXAL_ETC_DIR} (${_dir_bad}). Must be root-owned and not group-writable or world-accessible (0750 root:logxal)." \
                10
        fi
    fi
fi

if [ "$FAIL2BAN_ACTIVE" = false ]; then
    DESC_MSG="No automated intrusion defense active."
    if [ "$FAILED_LOGIN_COUNT" -gt 10 ]; then
        DESC_MSG="Detected ${FAILED_LOGIN_COUNT} failed bot login attempts in recent logs with no active ban jail."
    fi
    add_finding \
        "fail2ban_missing" \
        "warning" \
        "intrusion" \
        "No automated brute-force protection (fail2ban inactive)" \
        "$DESC_MSG" \
        10
fi

# Package Updates & Pending Reboot (Ubuntu, Debian, and RHEL/Rocky/Alma support)
PENDING_SECURITY_UPDATES=0
if [ -x /usr/lib/update-notifier/apt-check ]; then
    # apt-check emits "total;security" on stderr
    PKG_STATUS=$(_run_timed 15 /usr/lib/update-notifier/apt-check 2>&1 | grep -Eo '[0-9]+;[0-9]+' | head -n 1 || echo "0;0")
    PENDING_SECURITY_UPDATES=$(echo "${PKG_STATUS:-0;0}" | cut -d';' -f2 || echo 0)
elif has_cmd apt-get; then
    PENDING_SECURITY_UPDATES=$(_run_timed 15 apt-get -s -o Debug::NoLocking=true upgrade 2>/dev/null | grep -iE '^Inst .*security' | wc -l | tr -d ' ' || echo 0)
elif has_cmd dnf; then
    PENDING_SECURITY_UPDATES=$(_run_timed 15 dnf -q -C check-update --security 2>/dev/null | awk 'NF >= 3 && $1 !~ /^(Last|Security|Obsoleting)/ {c++} END {print c+0}' || echo 0)
fi
if ! [[ "$PENDING_SECURITY_UPDATES" =~ ^[0-9]+$ ]]; then
    PENDING_SECURITY_UPDATES=0
fi

if [ "$PENDING_SECURITY_UPDATES" -gt 0 ]; then
    add_finding \
        "security_updates_pending" \
        "info" \
        "updates" \
        "${PENDING_SECURITY_UPDATES} security package updates pending" \
        "Unapplied OS patches leave known CVE vulnerabilities unmitigated." \
        5
fi

# ==============================================================================
# Full Health Inspection (Option 1 Only)
# ==============================================================================

FAILED_UNITS_COUNT=0
ZOMBIE_PROCS=0

if [ "$MODE_SECURITY_ONLY" = false ]; then
    log_step "Auditing Running Services, Zombie Processes & Performance..."

    # Check for failed systemd units
    if has_cmd systemctl; then
        FAILED_UNITS_COUNT=$(_run_timed 10 systemctl --failed --no-legend 2>/dev/null | grep -E '\S' | wc -l | tr -d ' ' || echo 0)
        if [ -n "$FAILED_UNITS_COUNT" ] && [ "$FAILED_UNITS_COUNT" -gt 0 ] 2>/dev/null; then
            add_finding \
                "failed_systemd_units" \
                "warning" \
                "services" \
                "${FAILED_UNITS_COUNT} system service(s) currently in failed state" \
                "One or more systemd background services crashed or failed to start." \
                5
        fi
    fi

    # Check for zombie processes
    if has_cmd ps; then
        ZOMBIE_PROCS=$(_run_timed 10 ps -eo stat 2>/dev/null | grep -E '^Z' | wc -l | tr -d ' ' || echo 0)
        if [ -n "$ZOMBIE_PROCS" ] && [ "$ZOMBIE_PROCS" -gt 0 ] 2>/dev/null; then
            add_finding \
                "zombie_processes" \
                "info" \
                "processes" \
                "${ZOMBIE_PROCS} defunct/zombie process(es) detected" \
                "Parent processes exited without reaping child exit codes." \
                5
        fi
    fi

    # Disk usage warning
    if [ -n "$DISK_PERCENT" ] && [ "$DISK_PERCENT" -gt 85 ] 2>/dev/null; then
        add_finding \
            "disk_near_full" \
            "critical" \
            "storage" \
            "Root filesystem is ${DISK_PERCENT}% full" \
            "High disk usage may lead to write failures, log truncation, and crashed services." \
            15
    fi
fi

# Final Score Status
if [ "$SCORE" -ge 90 ]; then
    SCORE_STATUS="clean"
elif [ "$SCORE" -ge 60 ]; then
    SCORE_STATUS="needs_attention"
else
    SCORE_STATUS="critical"
fi

# ==============================================================================
# Generate Planned Hardening Actions
# ==============================================================================

PLAN_TITLES=()
PLAN_DETAILS=()
PLAN_ACTIONS=()

if [ "$FIREWALL_ACTIVE" = false ]; then
    PLAN_TITLES+=("Enable UFW Firewall & Whitelist Ports")
    PLAN_DETAILS+=("Sets default deny incoming, whitelists active SSH port ${DETECTED_SSH_PORT}, HTTP (80), and HTTPS (443).")
    PLAN_ACTIONS+=("enable_ufw")
fi

if [ ${#EXPOSED_PORTS[@]} -gt 0 ]; then
    PLAN_TITLES+=("Bind Internal Databases to Localhost (Manual / Compose)")
    PLAN_DETAILS+=("Detected exposed ports (${EXPOSED_PORTS[*]}). Bind to 127.0.0.1 in service/Docker Compose config (UFW alone does not block Docker-published ports).")
    PLAN_ACTIONS+=("manual_isolate_db_ports")
fi

if [ "$FAIL2BAN_ACTIVE" = false ]; then
    PLAN_TITLES+=("Install & Enable fail2ban Brute-Force Protection")
    PLAN_DETAILS+=("Installs fail2ban with default sshd jail to automatically ban malicious bot IPs.")
    PLAN_ACTIONS+=("install_fail2ban")
fi

if [ "$TOTAL_SWAP_MB" -eq 0 ]; then
    PLAN_TITLES+=("Allocate 2.0 GB Emergency Swapfile")
    PLAN_DETAILS+=("Creates and mounts a protected 2GB /swapfile to prevent sudden out-of-memory kernel crashes.")
    PLAN_ACTIONS+=("create_swap")
fi

UNATTENDED_ACTIVE=false
if has_cmd systemctl && (
    _run_timed 10 systemctl is-active --quiet unattended-upgrades 2>/dev/null \
    || _run_timed 10 systemctl is-enabled --quiet unattended-upgrades 2>/dev/null \
    || _run_timed 10 systemctl is-active --quiet apt-daily-upgrade.timer 2>/dev/null \
    || _run_timed 10 systemctl is-active --quiet dnf-automatic.timer 2>/dev/null
); then
    UNATTENDED_ACTIVE=true
fi

if [ "$UNATTENDED_ACTIVE" = false ] && ([ "$PENDING_SECURITY_UPDATES" -gt 0 ] || has_cmd apt-get || has_cmd dnf); then
    PLAN_TITLES+=("Enable Automated Security Updates")
    PLAN_DETAILS+=("Installs and enables unattended-upgrades so critical Linux security patches apply automatically.")
    PLAN_ACTIONS+=("enable_unattended_upgrades")
fi

# ==============================================================================
# Compute Pass/Fail Check Summary
# ==============================================================================

CRITICAL_COUNT=0
WARNING_COUNT=0
INFO_COUNT=0
for s in "${FINDING_SEVERITIES[@]}"; do
    case "$s" in
        critical) CRITICAL_COUNT=$((CRITICAL_COUNT + 1)) ;;
        warning)  WARNING_COUNT=$((WARNING_COUNT + 1)) ;;
        *)        INFO_COUNT=$((INFO_COUNT + 1)) ;;
    esac
done
FAILED_COUNT=${#FINDING_IDS[@]}
SKIPPED_COUNT=${#SKIPPED_CHECKS[@]}
# 6 DB port checks + firewall + 2 SSH + swap + fail2ban + security updates = 12 security checks (+3 full health = 15) + live host checks
TOTAL_CHECKS=$((12 + EXTRA_SECURITY_CHECKS))
if [ "$MODE_SECURITY_ONLY" = false ]; then
    TOTAL_CHECKS=$((TOTAL_CHECKS + 3))
fi
PASSED_COUNT=$((TOTAL_CHECKS - FAILED_COUNT - SKIPPED_COUNT))
if [ "$PASSED_COUNT" -lt 0 ]; then
    PASSED_COUNT=0
fi

EXIT_STATUS=0
if [ "$MODE_EXIT_CODE" = true ] && [ "$CRITICAL_COUNT" -gt 0 ]; then
    EXIT_STATUS=1
fi

# ==============================================================================
# OUTPUT GENERATION: JSON MODE
# ==============================================================================

if [ "$MODE_JSON" = true ]; then
    # Manual JSON generator (zero external jq dependency)
    printf '{\n'
    printf '  "audit_version": "2.5.0",\n'
    printf '  "timestamp": "%s",\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '  "security_score": %d,\n' "$SCORE"
    printf '  "status": "%s",\n' "$SCORE_STATUS"
    printf '  "check_summary": {\n'
    printf '    "total": %d,\n' "$TOTAL_CHECKS"
    printf '    "passed": %d,\n' "$PASSED_COUNT"
    printf '    "failed": %d,\n' "$FAILED_COUNT"
    printf '    "critical": %d,\n' "$CRITICAL_COUNT"
    printf '    "warning": %d,\n' "$WARNING_COUNT"
    printf '    "info": %d,\n' "$INFO_COUNT"
    printf '    "skipped": %d\n' "$SKIPPED_COUNT"
    printf '  },\n'
    printf '  "system_info": {\n'
    printf '    "os_name": "%s",\n' "$(json_escape "$OS_NAME")"
    printf '    "os_version": "%s",\n' "$(json_escape "$OS_VERSION")"
    printf '    "arch": "%s",\n' "$(json_escape "$OS_ARCH")"
    printf '    "kernel": "%s",\n' "$(json_escape "$KERNEL_VERSION")"
    printf '    "uptime_days": %d,\n' "$UPTIME_DAYS"
    printf '    "cpu_cores": %d,\n' "$CPU_CORES"
    printf '    "cpu_load_1m": "%s",\n' "$(json_escape "$CPU_LOAD_1M")"
    printf '    "total_ram_mb": %d,\n' "$TOTAL_RAM_MB"
    printf '    "used_ram_mb": %d,\n' "$USED_RAM_MB"
    printf '    "ram_pct": %d,\n' "$RAM_PERCENT"
    printf '    "total_swap_mb": %d,\n' "$TOTAL_SWAP_MB"
    printf '    "used_swap_mb": %d,\n' "$USED_SWAP_MB"
    printf '    "disk_total_gb": %d,\n' "$DISK_TOTAL_GB"
    printf '    "disk_used_gb": %d,\n' "$DISK_USED_GB"
    printf '    "disk_pct": %d,\n' "$DISK_PERCENT"
    printf '    "ssh_port": %d,\n' "$DETECTED_SSH_PORT"
    printf '    "firewall_active": %s,\n' "$FIREWALL_ACTIVE"
    printf '    "firewall_type": "%s",\n' "$(json_escape "$FIREWALL_TYPE")"
    printf '    "fail2ban_active": %s,\n' "$FAIL2BAN_ACTIVE"
    printf '    "ran_as_root": %s,\n' "$IS_ROOT"
    printf '    "public_ports": ['
    for _pi in "${!PUBLIC_OTHER_PORTS[@]}"; do
        if [ "$_pi" -gt 0 ]; then printf ', '; fi
        printf '%d' "${PUBLIC_OTHER_PORTS[$_pi]}"
    done
    printf ']\n'
    printf '  },\n'

    # Skipped Checks Array
    printf '  "skipped_checks": ['
    for sc in "${!SKIPPED_CHECKS[@]}"; do
        if [ "$sc" -gt 0 ]; then printf ','; fi
        printf '\n    "%s"' "$(json_escape "${SKIPPED_CHECKS[$sc]}")"
    done
    printf '\n  ],\n'

    # Findings Array
    printf '  "findings": ['
    for i in "${!FINDING_IDS[@]}"; do
        if [ "$i" -gt 0 ]; then printf ','; fi
        printf '\n    {\n'
        printf '      "id": "%s",\n' "$(json_escape "${FINDING_IDS[$i]}")"
        printf '      "severity": "%s",\n' "$(json_escape "${FINDING_SEVERITIES[$i]}")"
        printf '      "category": "%s",\n' "$(json_escape "${FINDING_CATEGORIES[$i]}")"
        printf '      "title": "%s",\n' "$(json_escape "${FINDING_TITLES[$i]}")"
        if [ "${FINDING_IDS[$i]}" = "firewall_inactive" ] || [ "${FINDING_CATEGORIES[$i]}" = "ssh" ]; then
            printf '      "ssh_port": %d,\n' "$DETECTED_SSH_PORT"
        fi
        printf '      "description": "%s"\n' "$(json_escape "${FINDING_DESCRIPTIONS[$i]}")"
        printf '    }'
    done
    printf '\n  ],\n'

    # Hardening Plan Array
    printf '  "hardening_plan": ['
    for j in "${!PLAN_TITLES[@]}"; do
        if [ "$j" -gt 0 ]; then printf ','; fi
        printf '\n    {\n'
        printf '      "action": "%s",\n' "$(json_escape "${PLAN_ACTIONS[$j]}")"
        printf '      "title": "%s",\n' "$(json_escape "${PLAN_TITLES[$j]}")"
        printf '      "detail": "%s",\n' "$(json_escape "${PLAN_DETAILS[$j]}")"
        printf '      "ssh_port": %d\n' "$DETECTED_SSH_PORT"
        printf '    }'
    done
    printf '\n  ]\n'
    printf '}\n'
    exit "$EXIT_STATUS"
fi

# ==============================================================================
# OUTPUT GENERATION: HUMAN READABLE CLI REPORT
# ==============================================================================

echo ""
echo -e "${C_BOLD}═══════════════════════════════════════════════════════════════════════════════${C_RESET}"
echo -e " ${C_BOLD}LOGXAL SECURITY AUDIT REPORT${C_RESET} · $(date -u '+%d %b %Y %H:%M UTC')"
echo -e "${C_BOLD}═══════════════════════════════════════════════════════════════════════════════${C_RESET}"
echo ""

# Pass / Fail Check Summary
if [ "$FAILED_COUNT" -eq 0 ] && [ "$SKIPPED_COUNT" -eq 0 ]; then
    echo -e " Audit Result: ${C_GREEN}PASS · All ${PASSED_COUNT}/${TOTAL_CHECKS} checks passed${C_RESET}"
elif [ "$CRITICAL_COUNT" -gt 0 ]; then
    echo -e " Audit Result: ${C_RED}FAIL · ${CRITICAL_COUNT} critical, ${WARNING_COUNT} warning (${PASSED_COUNT}/${TOTAL_CHECKS} checks passed)${C_RESET}"
else
    echo -e " Audit Result: ${C_YELLOW}WARN · ${FAILED_COUNT} check(s) need attention (${PASSED_COUNT}/${TOTAL_CHECKS} passed)${C_RESET}"
fi
if [ "$SKIPPED_COUNT" -gt 0 ]; then
    echo -e " ${C_YELLOW}Note: ${SKIPPED_COUNT} check(s) skipped (not running as root). Re-run with elevated privileges for full firewall inspection.${C_RESET}"
    for sc_msg in "${SKIPPED_CHECKS[@]}"; do
        echo -e "   ${C_DIM}• ${sc_msg}${C_RESET}"
    done
fi
echo ""

# System Metrics Summary
echo -e " ${C_BOLD}System Baseline:${C_RESET}"
echo -e "   • OS: ${OS_NAME} ${OS_VERSION} (${OS_ARCH}) · Kernel: ${KERNEL_VERSION}"
echo -e "   • CPU: ${CPU_CORES} Core(s) · Load (1m): ${CPU_LOAD_1M}"
echo -e "   • Memory: ${USED_RAM_MB}MB / ${TOTAL_RAM_MB}MB used (${RAM_PERCENT}%)"
if [ "$TOTAL_SWAP_MB" -eq 0 ]; then
    echo -e "   • Swap: ${C_RED}0 MB (Missing)${C_RESET}"
else
    echo -e "   • Swap: ${USED_SWAP_MB}MB / ${TOTAL_SWAP_MB}MB (${SWAP_PERCENT}%)"
fi
echo -e "   • Storage: ${DISK_USED_GB}GB / ${DISK_TOTAL_GB}GB used (${DISK_PERCENT}%)"
echo -e "   • SSH Port: ${DETECTED_SSH_PORT} · Firewall: $([ "$FIREWALL_ACTIVE" = true ] && echo -e "${C_GREEN}Active ($FIREWALL_TYPE)${C_RESET}" || echo -e "${C_RED}Inactive${C_RESET}")"
echo ""

# Findings List
if [ ${#FINDING_IDS[@]} -eq 0 ]; then
    echo -e " ${C_GREEN}✅ No critical vulnerabilities or system risks detected!${C_RESET}"
else
    echo -e " ${C_BOLD}Detected Items (${#FINDING_IDS[@]}):${C_RESET}"
    for k in "${!FINDING_IDS[@]}"; do
        SEV_COLOR="$C_YELLOW"
        SEV_ICON="⚠️ "
        if [ "${FINDING_SEVERITIES[$k]}" = "critical" ]; then
            SEV_COLOR="$C_RED"
            SEV_ICON="🔴"
        elif [ "${FINDING_SEVERITIES[$k]}" = "info" ]; then
            SEV_COLOR="$C_CYAN"
            SEV_ICON="ℹ️ "
        fi
        echo -e "   ${SEV_ICON} ${SEV_COLOR}${C_BOLD}${FINDING_TITLES[$k]}${C_RESET}"
        echo -e "      ${C_DIM}${FINDING_DESCRIPTIONS[$k]}${C_RESET}"
    done
fi
echo ""

# Planned Hardening Actions
if [ ${#PLAN_TITLES[@]} -gt 0 ]; then
    echo -e " ${C_BOLD}Planned Automated Fixes:${C_RESET}"
    for p in "${!PLAN_TITLES[@]}"; do
        echo -e "   ${C_GREEN}✔${C_RESET} ${C_BOLD}${PLAN_TITLES[$p]}${C_RESET}"
        echo -e "      ${C_DIM}${PLAN_DETAILS[$p]}${C_RESET}"
    done
    echo ""
fi

# Conversion Banner
echo -e "┌─────────────────────────────────────────────────────────────────────────────┐"
echo -e "│  ${C_BOLD}${C_CYAN}LOGXAL: 24/7 DevOps AI Agent & Server Recovery for Linux VPS${C_RESET}              │"
echo -e "├─────────────────────────────────────────────────────────────────────────────┤"
echo -e "│  Keep this server hardened and online automatically:                        │"
echo -e "│                                                                             │"
echo -e "│  ${C_GREEN}✔${C_RESET} ${C_BOLD}1-Tap Safe Hardening:${C_RESET} UFW firewall (60s auto-rollback), swap, fail2ban  │"
echo -e "│  ${C_GREEN}✔${C_RESET} ${C_BOLD}AI Crash Diagnosis:${C_RESET} Explains why a service crashed with 1-tap fixes     │"
echo -e "│  ${C_GREEN}✔${C_RESET} ${C_BOLD}Git-Push Deploys:${C_RESET} Auto SSL, reverse proxy, and zero-downtime rollouts  │"
echo -e "│  ${C_GREEN}✔${C_RESET} ${C_BOLD}Automated Backups:${C_RESET} Scheduled encrypted database backups to S3/R2         │"
echo -e "│                                                                             │"
echo -e "│  ${C_BOLD}👉 Secure this server in 1 click (Free Trial):${C_RESET}                             │"
echo -e "│     ${C_CYAN}https://logxal.com/connect?ref=audit_cli${C_RESET}                                │"
echo -e "└─────────────────────────────────────────────────────────────────────────────┘"
echo ""

exit "$EXIT_STATUS"
