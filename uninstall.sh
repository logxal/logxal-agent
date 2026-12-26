#!/usr/bin/env bash
# ============================================
# logxal VPS Agent — Uninstaller Script
# ============================================
#
# Usage:
#   curl -fsSL https://api.logxal.com/uninstall.sh | sudo bash
#
# This script completely removes the logxal agent, its configuration,
# its logs, and its systemd service from your server.
# ============================================

set -euo pipefail

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

info()    { echo -e "${BLUE}[INFO]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${BLUE}[!]${NC} $1" >&2; }
error()   { echo -e "${RED}[✗]${NC} $1"; }

_read_env_value() {
    local target_key="$1" file_path="$2" raw_line val
    raw_line=$(grep -E "^[[:space:]]*${target_key}=" "$file_path" | tail -n 1 || true)
    [[ -z "$raw_line" ]] && return 0
    val="${raw_line#*=}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "$val" == \"*\" && "$val" == *\" ]]; then
        val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && "$val" == *\' ]]; then
        val="${val:1:${#val}-2}"
    fi
    printf '%s' "$val"
}

_notify_backend_uninstall() {
    local config_file="$1"
    local token_file="$2"
    [[ -f "$config_file" ]] || return 0
    info "Notifying backend of uninstallation..."
    local api_url tok_override tok safe_tok http_status
    api_url="$(_read_env_value "LOGXAL_API_URL" "$config_file" || true)"
    tok=""
    if [[ -f "$token_file" ]]; then
        tok="$(_read_env_value "LOGXAL_SERVER_TOKEN" "$token_file" || true)"
    fi
    if [[ -z "$tok" ]]; then
        tok="$(_read_env_value "LOGXAL_SERVER_TOKEN" "$config_file" || true)"
    fi
    if [[ -n "${api_url:-}" && -n "${tok:-}" ]]; then
        local target_url py_bin curl_cfg
        target_url="${api_url%/}/agent/uninstall"
        py_bin=""
        if [[ -x "/opt/logxal/logxal-agent/venv/bin/python" ]]; then
            py_bin="/opt/logxal/logxal-agent/venv/bin/python"
        elif command -v python3 >/dev/null 2>&1; then
            py_bin="$(command -v python3)"
        fi

        if [[ -n "$py_bin" ]]; then
            curl_cfg="$(
                printf '%s\n%s\n' "$target_url" "$tok" | "$py_bin" -c '
import hashlib, hmac, sys, time
from urllib.parse import urlsplit
lines = sys.stdin.read().splitlines()
if len(lines) < 2:
    sys.exit(1)
url, token = lines[0].strip(), lines[1]
req_path = urlsplit(url).path or "/agent/uninstall"
ts_str = str(int(time.time()))
body_hash = hashlib.sha256(b"").hexdigest()
canonical = f"{ts_str}\nPOST\n{req_path}\n{body_hash}".encode("utf-8")
sig_hex = hmac.new(token.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
def _esc(val: str) -> str:
    return val.replace("\\", "\\\\").replace("\"", "\\\"").replace("\r", "").replace("\n", "")
print(f"header = \"Authorization: Bearer {_esc(token)}\"")
print(f"header = \"X-Logxal-Timestamp: {ts_str}\"")
print(f"header = \"X-Logxal-Signature: {sig_hex}\"")
print("header = \"X-Logxal-Sig-Version: v2\"")
' 2>/dev/null || true
            )"
        fi

        if [[ -z "${curl_cfg:-}" ]]; then
            safe_tok="${tok//\\/\\\\}"
            safe_tok="${safe_tok//\"/\\\"}"
            safe_tok="${safe_tok//$'\n'/}"
            safe_tok="${safe_tok//$'\r'/}"
            curl_cfg=$(printf 'header = "Authorization: Bearer %s"\n' "$safe_tok")
            unset safe_tok
        fi

        http_status="$(
            printf '%s\n' "$curl_cfg" | \
                curl -s -o /dev/null -w '%{http_code}' --max-time 10 --connect-timeout 5 \
                    -K - -X POST "${target_url}" \
                    -H "Content-Type: application/json" 2>/dev/null || echo "000"
        )"
        unset curl_cfg
        if [[ ! "$http_status" =~ ^2[0-9]{2}$ ]]; then
            warn "Backend uninstall notification returned HTTP ${http_status}; continuing local cleanup."
        fi
    fi
}

# Non-root hermetic test hook for uninstall notification precedence
if [[ "${LOGXAL_UNINSTALL_TEST_NOTIFY_ONLY:-0}" == "1" && $EUID -ne 0 ]]; then
    _notify_backend_uninstall "${LOGXAL_UNINSTALL_TEST_CONFIG_FILE:-}" "${LOGXAL_UNINSTALL_TEST_TOKEN_FILE:-}"
    exit 0
fi

# --- Pre-flight Checks ---
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root."
    echo "  Run: sudo bash uninstall.sh"
    exit 1
fi

info "Starting complete uninstallation of logxal agent..."

# 0. Notify backend if possible (prefer /var/lib/logxal/token.env override from token rotation)
_notify_backend_uninstall "/etc/logxal/config.env" "/var/lib/logxal/token.env"


# 1. Stop and disable systemd service
if systemctl is-active --quiet logxal-agent 2>/dev/null; then
    info "Stopping logxal-agent service..."
    systemctl stop logxal-agent
fi

if systemctl is-enabled --quiet logxal-agent 2>/dev/null; then
    info "Disabling logxal-agent service..."
    systemctl disable logxal-agent
fi

# 2. Remove systemd service file
if [[ -f /etc/systemd/system/logxal-agent.service ]]; then
    info "Removing systemd service file..."
    rm -f /etc/systemd/system/logxal-agent.service
    systemctl daemon-reload
fi

# 3. Remove agent files and directories (preserve shared host dirs if co-located)
SHARED_HOST=0
if [[ -f /etc/logxal/secrets.env || -f /etc/logxal/age-key.txt || -d /opt/logxal/.git ]]; then
    SHARED_HOST=1
fi

if [[ "$SHARED_HOST" -eq 1 ]]; then
    info "Shared host installation detected — removing agent state only while preserving host services..."
    rm -f /opt/logxal/uninstall.sh
    rm -f /etc/logxal/config.env /etc/logxal/config_cache.json /etc/logxal/service_allowlist.json /etc/logxal/release-public.key
    rm -f /var/lib/logxal/config_cache.json /var/lib/logxal/token.env
else
    info "Removing agent files and directories..."
    rm -rf /opt/logxal/logxal-agent
    rm -f /opt/logxal/uninstall.sh
    rm -f /usr/local/bin/logxal-agent
    rm -rf /etc/logxal
    rm -rf /var/log/logxal
    rm -rf /var/lib/logxal
    rm -rf /var/run/logxal /run/logxal
fi

# 4. Remove sudoers file
if [[ -f /etc/sudoers.d/logxal ]]; then
    info "Removing sudoers permissions..."
    rm -f /etc/sudoers.d/logxal
fi

# 5. Remove system user (only when not shared with other services on this host)
if [[ "$SHARED_HOST" -eq 0 ]] && id "logxal" &>/dev/null; then
    info "Removing logxal system user..."
    userdel logxal 2>/dev/null || true
fi

echo ""
success "logxal agent has been completely removed from this server."
echo ""
