#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: systemctl restart
# Confinement: Strict systemd unit regex + mandatory critical-service denylist
#              + static allowed service catalog or root-owned allowlist check
# Security invariant: NEVER reads logxal-writable /var/lib/logxal/config_cache.json
# ==============================================================================
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Error: Usage: op_systemctl_restart.sh <unit_name>" >&2
    exit 1
fi

UNIT="$1"
if [[ ${#UNIT} -gt 64 || ! "$UNIT" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.@-]*$ ]]; then
    echo "Error: Invalid unit name format: $UNIT" >&2
    exit 1
fi

BASE_UNIT="${UNIT%.service}"
LOWER_BASE="$(printf '%s' "$BASE_UNIT" | tr '[:upper:]' '[:lower:]')"

# Hard security denylist: critical host access, networking, security, and init services
case "$LOWER_BASE" in
    sshd|ssh|systemd-journald|networking|systemd-networkd|networkmanager|ufw|iptables|nftables|firewalld|systemd-resolved|systemd-logind|systemd-udevd|dbus|polkit|auditd|rsyslog|cron|atd|getty@*)
        echo "Error: Unit '$UNIT' is on the mandatory security denylist." >&2
        exit 1
        ;;
esac

ALLOWED=0
case "$LOWER_BASE" in
    nginx|caddy|apache2|httpd|postgresql|mysql|mariadb|redis|redis-server|mongod|rabbitmq-server|elasticsearch|docker|containerd|fail2ban|unattended-upgrades|logxal-agent|traefik|haproxy|supervisor|supervisord|prometheus|grafana-server)
        ALLOWED=1
        ;;
esac

_is_trusted_root_binary() {
    local bin_path="$1"
    [[ -n "$bin_path" && -x "$bin_path" ]] || return 1
    # When executing as root via sudoers, verify binary is root-owned and not group/world writable
    if [[ "$(id -u)" -eq 0 ]]; then
        local resolved owner mode_oct
        resolved="$(readlink -f "$bin_path" 2>/dev/null || echo "$bin_path")"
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

if [[ "$ALLOWED" -ne 1 ]]; then
    # Prefer OS-managed /usr/bin/python3; only fall back to root-owned agent venv python
    PY_BIN=""
    for _cand in "/usr/bin/python3" "/opt/logxal/logxal-agent/venv/bin/python"; do
        if _is_trusted_root_binary "$_cand"; then
            PY_BIN="$_cand"
            break
        fi
    done
    if [[ -z "$PY_BIN" && "$(id -u)" -ne 0 ]]; then
        PY_BIN="$(command -v python3 || true)"
    fi

    if [[ -n "$PY_BIN" ]]; then
        if "$PY_BIN" - "$UNIT" "$BASE_UNIT" <<'PYEOF'
import json
import os
import stat
import sys

unit, base = sys.argv[1], sys.argv[2]
candidates = {unit, base, f"{base}.service"}

# Security invariant (AG-11): NEVER read logxal-writable /var/lib/logxal/config_cache.json.
# Only trust root-owned, non-symlink, non-group/world-writable allowlists under /etc/logxal/.
TRUSTED_ALLOWLIST_PATHS = (
    "/etc/logxal/service_allowlist.json",
    "/etc/logxal/config_cache.json",
)

for path in TRUSTED_ALLOWLIST_PATHS:
    try:
        parent_st = os.lstat(os.path.dirname(path))
        if not stat.S_ISDIR(parent_st.st_mode):
            continue
        if parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
            continue

        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            continue
        if st.st_uid != 0 or (st.st_mode & 0o022) != 0:
            continue

        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            continue

        allowed_units = data.get("allowed_units") or []
        if isinstance(allowed_units, list):
            for entry in allowed_units:
                if isinstance(entry, str) and entry.strip() in candidates:
                    sys.exit(0)

        wl = data.get("command_whitelist") or []
        if isinstance(wl, list):
            for entry in wl:
                if not isinstance(entry, str):
                    continue
                cleaned = entry[5:].strip() if entry.startswith("sudo ") else entry.strip()
                parts = cleaned.split()
                if (
                    len(parts) == 3
                    and parts[0] in ("systemctl", "/bin/systemctl", "/usr/bin/systemctl")
                    and parts[1] in ("restart", "reload")
                    and parts[2] in candidates
                ):
                    sys.exit(0)
    except Exception:
        continue

sys.exit(1)
PYEOF
        then
            ALLOWED=1
        fi
    fi
fi

if [[ "$ALLOWED" -ne 1 ]]; then
    echo "Error: Unit '$UNIT' is not in the allowed service restart list." >&2
    exit 1
fi

if [[ "$LOWER_BASE" == "logxal-agent" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        /usr/bin/systemctl reset-failed logxal-agent-self-restart 2>/dev/null || true
        systemd-run --no-block --collect --unit=logxal-agent-self-restart \
            --description="Deferred restart of logxal-agent outside daemon cgroup" \
            -- /bin/systemctl restart "${BASE_UNIT}.service" >/dev/null
        echo "Scheduled deferred restart for ${BASE_UNIT}.service"
        exit 0
    fi
fi

exec /bin/systemctl restart "${BASE_UNIT}.service"
