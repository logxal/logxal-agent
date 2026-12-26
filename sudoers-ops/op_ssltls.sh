#!/usr/bin/env bash
# Zero-wildcard sudoers wrapper for /usr/bin/certbot
# Strict flag allowlist — blocks arbitrary hooks, custom configs, --nginx-ctl, and prefix tricks.
set -euo pipefail
umask 0022

# Escape tight 64M daemon cgroup when invoked from logxal-agent.service
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=MemoryMax=512M --property=MemorySwapMax=128M \
            --property=CPUQuota=80% --property=TasksMax=128 \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@"
    fi
fi

if [[ $# -lt 1 ]]; then
    echo "Error: op_ssltls requires an action (certonly, delete, or cert-exists)" >&2
    exit 1
fi

ACTION="$1"
shift
if [[ "$ACTION" == "cert-exists" ]]; then
    if [[ $# -ne 1 ]]; then
        echo "Error: Usage: op_ssltls cert-exists <domain>" >&2
        exit 1
    fi
    DOMAIN="$1"
    if [[ ! "$DOMAIN" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$ ]] || [[ "$DOMAIN" == *".."* ]]; then
        echo "Error: Forbidden argument detected: invalid domain '$DOMAIN'" >&2
        exit 1
    fi
    if [[ "$(id -u)" -eq 0 ]]; then
        LE_ROOT="/etc/letsencrypt"
    else
        LE_ROOT="${LOGXAL_TEST_LETSENCRYPT_DIR:-/etc/letsencrypt}"
    fi
    python3 - "$LE_ROOT" "$DOMAIN" <<'PYEOF'
import os, sys

le_root = os.path.realpath(sys.argv[1])
domain = sys.argv[2]
prefix = le_root.rstrip("/") + "/"

for fname in ("fullchain.pem", "privkey.pem"):
    p = os.path.join(le_root, "live", domain, fname)
    if not os.path.exists(p):
        sys.exit(1)
    real = os.path.realpath(p)
    if not real.startswith(prefix):
        sys.stderr.write(f"Error: Certificate symlink escapes letsencrypt root: {p} -> {real}\n")
        sys.exit(2)
    if not os.path.isfile(real) or not os.access(real, os.R_OK):
        sys.exit(1)
    try:
        if os.path.getsize(real) <= 0:
            sys.exit(1)
    except OSError:
        sys.exit(1)
sys.exit(0)
PYEOF
    exit $?
fi

if [[ "$ACTION" != "certonly" && "$ACTION" != "delete" && "$ACTION" != "renew" ]]; then
    echo "Error: Unsupported certbot action: $ACTION (only certonly, renew, delete, and cert-exists allowed)" >&2
    exit 1
fi

SAFE_ARGS=("$ACTION")
HAS_TARGET=0

while [[ $# -gt 0 ]]; do
    arg="$1"
    shift
    case "$arg" in
        --nginx|--standalone|--webroot|--non-interactive|-n|--agree-tos|--force-renewal|--quiet|-q|--keep-until-expiring|--expand|--no-eff-email)
            SAFE_ARGS+=("$arg")
            ;;
        -d|--cert-name)
            if [[ $# -eq 0 ]]; then
                echo "Error: Missing value for $arg" >&2
                exit 1
            fi
            val="$1"
            shift
            if [[ ! "$val" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$ ]] || [[ "$val" == *".."* ]]; then
                echo "Error: Forbidden argument detected: invalid domain/cert-name '$val'" >&2
                exit 1
            fi
            HAS_TARGET=1
            SAFE_ARGS+=("$arg" "$val")
            ;;
        -m|--email)
            if [[ $# -eq 0 ]]; then
                echo "Error: Missing value for $arg" >&2
                exit 1
            fi
            val="$1"
            shift
            if [[ ! "$val" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
                echo "Error: Forbidden argument detected: invalid email '$val'" >&2
                exit 1
            fi
            SAFE_ARGS+=("$arg" "$val")
            ;;
        -w|--webroot-path)
            if [[ $# -eq 0 ]]; then
                echo "Error: Missing value for $arg" >&2
                exit 1
            fi
            val="$1"
            shift
            if [[ "$val" == -* ]] || [[ "$val" == *".."* ]] || [[ ! "$val" =~ ^(/var/www/|/opt/logxal-apps/|/opt/logxal-proxy/)[A-Za-z0-9._/-]+$ ]]; then
                echo "Error: Forbidden argument detected: invalid webroot '$val'" >&2
                exit 1
            fi
            SAFE_ARGS+=("$arg" "$val")
            ;;
        *)
            echo "Error: Forbidden argument detected: $arg" >&2
            exit 1
            ;;
    esac
done

if [[ "$ACTION" != "renew" && "$HAS_TARGET" -ne 1 ]]; then
    echo "Error: op_ssltls requires -d or --cert-name" >&2
    exit 1
fi

CERTBOT_BIN=""
for p in /usr/bin/certbot /snap/bin/certbot /usr/local/bin/certbot; do
    if [[ -x "$p" ]]; then
        CERTBOT_BIN="$p"
        break
    fi
done

if [[ -z "$CERTBOT_BIN" ]]; then
    echo "Error: certbot is not installed on this server (install certbot package first)" >&2
    exit 1
fi

if [[ "$(id -u)" -eq 0 ]]; then
    LOCK_DIR="/run/logxal-locks"
    install -d -o root -g root -m 0700 "$LOCK_DIR"
else
    LOCK_DIR="${TMPDIR:-/tmp}/logxal-locks-$(id -u)"
    mkdir -p "$LOCK_DIR"
    chmod 0700 "$LOCK_DIR"
fi
LOCK_FILE="${LOCK_DIR}/certbot.lock"
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    flock -w 120 9 || {
        echo "Error: timed out waiting for certbot lock" >&2
        exit 1
    }
fi

exec "$CERTBOT_BIN" "${SAFE_ARGS[@]}"
