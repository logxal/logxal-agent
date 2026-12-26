#!/usr/bin/env bash
# ============================================
# logxal VPS Agent — Fail-Closed Updater Script
# ============================================
#
# IMPORTANT: This script is called from within the agent process
# (as a child of the logxal-agent systemd service). The restart
# MUST use systemd-run so it runs outside the agent's cgroup,
# otherwise `systemctl restart` kills this script before it finishes.
#
# Security:
#   - Strictly fail-closed on BOTH SHA-256 checksum AND Ed25519 signature
#   - Verifies signature against /etc/logxal/release-public.key before extracting
#   - Supports pinned GitHub Releases (LOGXAL_RELEASE_REPO) or backend mirror
# ============================================
set -euo pipefail

if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    LOCK_DIR="/run/logxal-locks"
    mkdir -p "$LOCK_DIR" 2>/dev/null || true
    chmod 0700 "$LOCK_DIR" 2>/dev/null || true
else
    LOCK_DIR="${TMPDIR:-/tmp}/logxal-locks-$(id -u)"
    mkdir -p "$LOCK_DIR" 2>/dev/null || true
    chmod 0700 "$LOCK_DIR" 2>/dev/null || true
fi
if [[ -L "$LOCK_DIR" ]]; then
    echo "ERROR: Refusing symlinked lock directory: $LOCK_DIR" >&2
    exit 1
fi
LOCK_FILE="${LOCK_DIR}/agent-update.lock"
INSTALL_DIR="/opt/logxal/logxal-agent"
CONFIG_FILE="/etc/logxal/config.env"
PUBLIC_KEY_FILE="/etc/logxal/release-public.key"
SERVICE_NAME="logxal-agent"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
LOG_DIR="/var/log/logxal"
AGENT_USER="logxal"
if [[ "$(id -u)" -ne 0 ]]; then
    INSTALL_DIR="${LOGXAL_UPDATE_TEST_INSTALL_DIR:-$INSTALL_DIR}"
    CONFIG_FILE="${LOGXAL_UPDATE_TEST_CONFIG_FILE:-$CONFIG_FILE}"
    PUBLIC_KEY_FILE="${LOGXAL_UPDATE_TEST_PUBLIC_KEY_FILE:-$PUBLIC_KEY_FILE}"
    SERVICE_FILE="${LOGXAL_UPDATE_TEST_SERVICE_FILE:-$SERVICE_FILE}"
    LOG_DIR="${LOGXAL_UPDATE_TEST_LOG_DIR:-$LOG_DIR}"
fi

# --- Helper Functions ---
info()    { echo -e "\033[0;34m[INFO]\033[0m $1"; }
success() { echo -e "\033[0;32m[✓]\033[0m $1"; }
error()   { echo -e "\033[0;31m[✗]\033[0m $1" >&2; }

# --- Argument Parsing ---
if [[ $# -lt 1 ]]; then
    error "Usage: $0 <target_version>"
    exit 1
fi
TARGET_VERSION="$1"
if [[ ! "$TARGET_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    error "Invalid version format: ${TARGET_VERSION} (expected X.Y.Z)"
    exit 1
fi

# Monotonic version enforcement (fail-closed downgrade protection)
if [[ -f "${INSTALL_DIR}/VERSION.txt" ]]; then
    CURRENT_VERSION="$(tr -d '[:space:]' < "${INSTALL_DIR}/VERSION.txt" 2>/dev/null || true)"
    if [[ "$CURRENT_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        IFS='.' read -r cur_maj cur_min cur_pat <<< "$CURRENT_VERSION"
        IFS='.' read -r tgt_maj tgt_min tgt_pat <<< "$TARGET_VERSION"
        if (( 10#$tgt_maj < 10#$cur_maj || (10#$tgt_maj == 10#$cur_maj && 10#$tgt_min < 10#$cur_min) || (10#$tgt_maj == 10#$cur_maj && 10#$tgt_min == 10#$cur_min && 10#$tgt_pat < 10#$cur_pat) )); then
            error "Refusing version downgrade: installed=${CURRENT_VERSION}, target=${TARGET_VERSION}"
            exit 1
        fi
    fi
fi

# Ensure root updater escapes logxal-agent.service's tight 64M daemon cgroup before locking or pip install
umask 0022
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=MemoryMax=1G --property=MemorySwapMax=256M \
            --property=CPUQuota=80% --property=TasksMax=256 \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@"
    fi
fi

# --- Exclusive kernel lock (auto-released by OS on crash/exit; fallback to noclobber if flock unavailable) ---
USING_FLOCK=0
if command -v flock >/dev/null 2>&1; then
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        error "Update is already in progress (flock held on: $LOCK_FILE)."
        exit 1
    fi
    USING_FLOCK=1
else
    if { set -C; 2>/dev/null > "$LOCK_FILE"; }; then
        trap 'rm -f "$LOCK_FILE"' EXIT
    else
        error "Update is already in progress (lock file exists: $LOCK_FILE)."
        exit 1
    fi
fi

if [[ ! -f "$CONFIG_FILE" ]]; then
    error "Configuration file not found: $CONFIG_FILE"
    exit 1
fi

# Strictly parse inert KEY=VALUE pairs from config.env without sourcing/executing shell code
_read_env_value() {
    local target_key="$1"
    local file_path="$2"
    local raw_line val
    raw_line=$(grep -E "^[[:space:]]*${target_key}=" "$file_path" | tail -n 1 || true)
    [[ -z "$raw_line" ]] && return 0
    val="${raw_line#*=}"
    # Strip trailing inline whitespace cleanly
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "$val" == \"*\" && "$val" == *\" ]]; then
        val="${val:1:${#val}-2}"
    elif [[ "$val" == \'*\' && "$val" == *\' ]]; then
        val="${val:1:${#val}-2}"
    fi
    # Reject control chars, newlines, or command substitution metacharacters
    if [[ "$val" == *$'\n'* || "$val" == *$'\r'* || "$val" == *'$('* || "$val" == *'`'* ]]; then
        error "Unsafe characters detected in ${target_key} inside ${file_path}"
        exit 1
    fi
    printf '%s' "$val"
}

BACKEND_URL="$(_read_env_value "LOGXAL_API_URL" "$CONFIG_FILE")"
RELEASE_REPO="$(_read_env_value "LOGXAL_RELEASE_REPO" "$CONFIG_FILE")"

if [[ -z "$BACKEND_URL" && -z "$RELEASE_REPO" ]]; then
    error "Neither LOGXAL_API_URL nor LOGXAL_RELEASE_REPO is configured."
    exit 1
fi

# Ensure public release signing key is installed (fail-closed)
if [[ ! -f "$PUBLIC_KEY_FILE" ]]; then
    if [[ -f "${INSTALL_DIR}/release-public.key" ]]; then
        install -m 0644 "${INSTALL_DIR}/release-public.key" "$PUBLIC_KEY_FILE"
    else
        error "Release public key missing at ${PUBLIC_KEY_FILE}. Refusing unverified update."
        exit 1
    fi
fi

TMP_DIR="$(mktemp -d /tmp/logxal-update-XXXXXX)"
if [[ "$USING_FLOCK" -eq 1 ]]; then
    trap 'rm -rf "$TMP_DIR"' EXIT
else
    trap 'rm -rf "$TMP_DIR"; rm -f "$LOCK_FILE"' EXIT
fi
ARCHIVE_PATH="${TMP_DIR}/logxal-agent.tar.gz"
SHA_PATH="${TMP_DIR}/logxal-agent.tar.gz.sha256"
SIG_PATH="${TMP_DIR}/logxal-agent.tar.gz.sig"

info "Starting verified update to version ${TARGET_VERSION}..."

CURL_OPTS=(-fsSL --max-time 60)
if [[ -n "$RELEASE_REPO" ]]; then
    if [[ ! "$RELEASE_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
        error "Invalid LOGXAL_RELEASE_REPO format: ${RELEASE_REPO}"
        exit 1
    fi
    CURL_OPTS+=(--proto '=https' --tlsv1.2)
    BASE_URL="https://github.com/${RELEASE_REPO}/releases/download/v${TARGET_VERSION}"
    DOWNLOAD_URL="${BASE_URL}/logxal-agent-v${TARGET_VERSION}.tar.gz"
    SHA_URL="${BASE_URL}/logxal-agent-v${TARGET_VERSION}.tar.gz.sha256"
    SIG_URL="${BASE_URL}/logxal-agent-v${TARGET_VERSION}.tar.gz.sig"
else
    if [[ "$BACKEND_URL" == https://* ]]; then
        CURL_OPTS+=(--proto '=https' --tlsv1.2)
    fi
    DOWNLOAD_URL="${BACKEND_URL}/agent/download"
    SHA_URL="${DOWNLOAD_URL}.sha256"
    SIG_URL="${DOWNLOAD_URL}.sig"
fi

info "Downloading release archive from ${DOWNLOAD_URL}..."
curl "${CURL_OPTS[@]}" "$DOWNLOAD_URL" -o "$ARCHIVE_PATH" || {
    error "Failed to download release archive."
    exit 1
}

# --- Fail-Closed SHA-256 Checksum Verification ---
curl "${CURL_OPTS[@]}" "$SHA_URL" -o "$SHA_PATH" || {
    error "Failed to download mandatory SHA-256 checksum (${SHA_URL}). Aborting update."
    exit 1
}
if [[ ! -s "$SHA_PATH" ]]; then
    error "Empty SHA-256 checksum file. Aborting update."
    exit 1
fi
EXPECTED_HASH="$(awk '{print $1}' "$SHA_PATH")"
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL_HASH="$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')"
else
    ACTUAL_HASH="$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')"
fi
if [[ -z "$EXPECTED_HASH" || "$EXPECTED_HASH" != "$ACTUAL_HASH" ]]; then
    error "SHA-256 checksum mismatch! Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}. Refusing tampered archive."
    exit 1
fi
success "SHA-256 checksum verified: ${ACTUAL_HASH}"

# --- Fail-Closed Ed25519 Signature Verification ---
curl "${CURL_OPTS[@]}" "$SIG_URL" -o "$SIG_PATH" || {
    error "Failed to download mandatory Ed25519 signature (${SIG_URL}). Aborting update."
    exit 1
}
if [[ ! -s "$SIG_PATH" ]]; then
    error "Empty Ed25519 signature file. Aborting update."
    exit 1
fi

PYTHON_BIN="${INSTALL_DIR}/venv/bin/python"
command -v "$PYTHON_BIN" >/dev/null 2>&1 || PYTHON_BIN="python3"

info "Verifying Ed25519 signature against ${PUBLIC_KEY_FILE}..."
"$PYTHON_BIN" - "$PUBLIC_KEY_FILE" "$ARCHIVE_PATH" "$SIG_PATH" <<'PYEOF' || {
import binascii
import sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

pub_path, archive_path, sig_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(pub_path, "rb") as f:
    key_data = f.read().strip()
if b"BEGIN PUBLIC KEY" in key_data:
    pub = serialization.load_pem_public_key(key_data)
else:
    pub = ed25519.Ed25519PublicKey.from_public_bytes(binascii.unhexlify(key_data))

if not isinstance(pub, ed25519.Ed25519PublicKey):
    raise SystemExit("Public key is not an Ed25519 key")

with open(archive_path, "rb") as f:
    archive_bytes = f.read()
with open(sig_path, "rb") as f:
    sig_raw = f.read().strip()
    try:
        sig = binascii.unhexlify(sig_raw)
    except Exception:
        sig = sig_raw

pub.verify(sig, archive_bytes)
PYEOF
    error "Ed25519 signature verification failed! Refusing to install untrusted update archive."
    exit 1
}
success "Ed25519 release signature verified."

info "Extracting verified archive..."
EXTRACT_DIR="${TMP_DIR}/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

AGENT_SRC="$EXTRACT_DIR"
if [[ -d "${EXTRACT_DIR}/logxal-agent-main" ]]; then
    AGENT_SRC="${EXTRACT_DIR}/logxal-agent-main"
fi

# Verify extracted VERSION.txt matches TARGET_VERSION (prevents signed rollback replay)
if [[ ! -f "${AGENT_SRC}/VERSION.txt" || -L "${AGENT_SRC}/VERSION.txt" ]]; then
    error "Extracted archive is missing a valid VERSION.txt!"
    exit 1
fi
EXTRACTED_VERSION="$(tr -d '[:space:]' < "${AGENT_SRC}/VERSION.txt")"
if [[ ! "$EXTRACTED_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || "$EXTRACTED_VERSION" != "$TARGET_VERSION" ]]; then
    error "Extracted VERSION.txt (${EXTRACTED_VERSION}) does not match target version (${TARGET_VERSION})!"
    exit 1
fi

# --- Snapshot pre-update live agent files for atomic rollback on failure (P0-2) ---
MANAGED_TOP_FILES=(agent.py config.py VERSION.txt requirements.txt requirements.lock logxal-agent.service release-public.key update.sh uninstall.sh install.sh audit.sh harden.sh setup-docker-ufw-guard.sh)
MANAGED_DIRS=(collectors reporters executor utils sudoers-ops)
ROLLBACK_DIR="${TMP_DIR}/rollback-backup"
mkdir -p "${ROLLBACK_DIR}/files" "${ROLLBACK_DIR}/dirs"

for item in "${MANAGED_TOP_FILES[@]}"; do
    if [[ -f "${INSTALL_DIR}/${item}" ]]; then
        cp -p "${INSTALL_DIR}/${item}" "${ROLLBACK_DIR}/files/${item}"
    fi
done
for dir in "${MANAGED_DIRS[@]}"; do
    if [[ -d "${INSTALL_DIR}/${dir}" ]]; then
        cp -rp "${INSTALL_DIR}/${dir}" "${ROLLBACK_DIR}/dirs/${dir}"
    fi
done
if [[ -f "$SERVICE_FILE" ]]; then
    cp -p "$SERVICE_FILE" "${ROLLBACK_DIR}/service.unit"
fi
if [[ "$(id -u)" -eq 0 && -f /etc/sudoers.d/logxal ]]; then
    cp -p /etc/sudoers.d/logxal "${ROLLBACK_DIR}/sudoers.logxal"
fi
cp -p "$CONFIG_FILE" "${ROLLBACK_DIR}/config.env"

DEPS_MODIFIED=0

_rollback_update() {
    info "Restoring pre-update agent files and configuration..."
    local item dir
    for item in "${MANAGED_TOP_FILES[@]}"; do
        rm -f "${INSTALL_DIR}/.${item}.new" 2>/dev/null || true
        if [[ -f "${ROLLBACK_DIR}/files/${item}" ]]; then
            cp -pf "${ROLLBACK_DIR}/files/${item}" "${INSTALL_DIR}/${item}" 2>/dev/null || true
            if [[ "$(id -u)" -eq 0 ]]; then
                chown root:root "${INSTALL_DIR}/${item}" 2>/dev/null || true
                chmod go-w,a+r "${INSTALL_DIR}/${item}" 2>/dev/null || true
                if [[ "$item" == *.sh ]]; then
                    chmod 755 "${INSTALL_DIR}/${item}" 2>/dev/null || true
                fi
            elif [[ "$item" == *.sh ]]; then
                chmod 755 "${INSTALL_DIR}/${item}" 2>/dev/null || true
            fi
        else
            rm -f "${INSTALL_DIR}/${item}" 2>/dev/null || true
        fi
    done

    for dir in "${MANAGED_DIRS[@]}"; do
        rm -rf "${INSTALL_DIR}/.${dir}.new" "${INSTALL_DIR}/.${dir}.old" "${INSTALL_DIR}/.${dir}.rollback" 2>/dev/null || true
        if [[ -d "${ROLLBACK_DIR}/dirs/${dir}" ]]; then
            cp -rp "${ROLLBACK_DIR}/dirs/${dir}" "${INSTALL_DIR}/.${dir}.rollback" 2>/dev/null || true
            if [[ -d "${INSTALL_DIR}/${dir}" ]]; then
                mv "${INSTALL_DIR}/${dir}" "${INSTALL_DIR}/.${dir}.old" 2>/dev/null || true
            fi
            if [[ -d "${INSTALL_DIR}/.${dir}.rollback" ]]; then
                mv "${INSTALL_DIR}/.${dir}.rollback" "${INSTALL_DIR}/${dir}" 2>/dev/null || true
            fi
            rm -rf "${INSTALL_DIR}/.${dir}.old" 2>/dev/null || true
        else
            rm -rf "${INSTALL_DIR}/${dir}" 2>/dev/null || true
        fi
    done

    chmod 755 "${INSTALL_DIR}"/*.sh 2>/dev/null || true
    if [[ -d "${INSTALL_DIR}/sudoers-ops" ]]; then
        chmod 755 "${INSTALL_DIR}/sudoers-ops"/*.sh "${INSTALL_DIR}/sudoers-ops/_safe_fs.py" "${INSTALL_DIR}/sudoers-ops/_validate_compose.py" 2>/dev/null || true
    fi
    if [[ "$(id -u)" -eq 0 ]]; then
        chown -R root:root "${INSTALL_DIR}" 2>/dev/null || true
        chmod -R go-w,a+rX "${INSTALL_DIR}" 2>/dev/null || true
        if [[ -f "${ROLLBACK_DIR}/service.unit" ]]; then
            cp -pf "${ROLLBACK_DIR}/service.unit" "$SERVICE_FILE" 2>/dev/null || true
            chmod 644 "$SERVICE_FILE" 2>/dev/null || true
            systemctl daemon-reload 2>/dev/null || true
        fi
        if [[ -f "${ROLLBACK_DIR}/sudoers.logxal" ]]; then
            cp -pf "${ROLLBACK_DIR}/sudoers.logxal" /etc/sudoers.d/logxal 2>/dev/null || true
            chown root:root /etc/sudoers.d/logxal 2>/dev/null || true
            chmod 440 /etc/sudoers.d/logxal 2>/dev/null || true
        fi
    fi
    if [[ -f "${ROLLBACK_DIR}/config.env" ]]; then
        cp -pf "${ROLLBACK_DIR}/config.env" "$CONFIG_FILE" 2>/dev/null || true
        if [[ "$(id -u)" -eq 0 ]]; then
            chown root:"$AGENT_USER" "$CONFIG_FILE" 2>/dev/null || true
            chmod 640 "$CONFIG_FILE" 2>/dev/null || true
        fi
    fi
    if [[ "${DEPS_MODIFIED:-0}" -eq 1 && -x "${INSTALL_DIR}/venv/bin/pip" ]]; then
        info "Re-syncing Python dependencies to pre-update state..."
        if [[ -s "${ROLLBACK_DIR}/preupdate-freeze.txt" ]]; then
            "${INSTALL_DIR}/venv/bin/pip" install -q -r "${ROLLBACK_DIR}/preupdate-freeze.txt" 2>/dev/null || true
        elif [[ -f "${INSTALL_DIR}/requirements.lock" ]]; then
            "${INSTALL_DIR}/venv/bin/pip" install -q --require-hashes -r "${INSTALL_DIR}/requirements.lock" 2>/dev/null || true
        elif [[ -f "${INSTALL_DIR}/requirements.txt" ]]; then
            "${INSTALL_DIR}/venv/bin/pip" install -q -r "${INSTALL_DIR}/requirements.txt" 2>/dev/null || true
        fi
    fi
}

_on_update_copy_err() {
    local lineno="$1"
    trap - ERR
    error "Update interrupted at line ${lineno}; restoring pre-update state..."
    _rollback_update
    exit 1
}

trap '_on_update_copy_err $LINENO' ERR

# --- Copy verified files atomically (preserving venv, config, and running update.sh inode) ---
info "Updating agent files atomically..."
for item in "${MANAGED_TOP_FILES[@]}"; do
    if [[ -f "${AGENT_SRC}/${item}" ]]; then
        cp -f "${AGENT_SRC}/${item}" "${INSTALL_DIR}/.${item}.new"
        if [[ "$(id -u)" -eq 0 ]]; then
            chown root:root "${INSTALL_DIR}/.${item}.new" 2>/dev/null || true
            chmod go-w,a+r "${INSTALL_DIR}/.${item}.new" 2>/dev/null || true
            if [[ "$item" == *.sh ]]; then
                chmod 755 "${INSTALL_DIR}/.${item}.new" 2>/dev/null || true
            fi
        fi
        mv -f "${INSTALL_DIR}/.${item}.new" "${INSTALL_DIR}/${item}"
    fi
done

for dir in "${MANAGED_DIRS[@]}"; do
    if [[ -d "${AGENT_SRC}/${dir}" ]]; then
        rm -rf "${INSTALL_DIR}/.${dir}.new" "${INSTALL_DIR}/.${dir}.old"
        cp -r "${AGENT_SRC}/${dir}" "${INSTALL_DIR}/.${dir}.new"
        if [[ "$(id -u)" -eq 0 ]]; then
            chown -R root:root "${INSTALL_DIR}/.${dir}.new" 2>/dev/null || true
            chmod -R go-w,a+rX "${INSTALL_DIR}/.${dir}.new" 2>/dev/null || true
            if [[ "$dir" == "sudoers-ops" ]]; then
                chmod 755 "${INSTALL_DIR}/.${dir}.new"/*.sh "${INSTALL_DIR}/.${dir}.new/_safe_fs.py" "${INSTALL_DIR}/.${dir}.new/_validate_compose.py" 2>/dev/null || true
            fi
        fi
        if [[ -d "${INSTALL_DIR}/${dir}" ]]; then
            mv "${INSTALL_DIR}/${dir}" "${INSTALL_DIR}/.${dir}.old"
        fi
        mv "${INSTALL_DIR}/.${dir}.new" "${INSTALL_DIR}/${dir}"
        rm -rf "${INSTALL_DIR}/.${dir}.old"
    fi
done

# Harden permissions (root-owned code & sudoers wrappers; /etc/logxal root:logxal)
chmod 755 "${INSTALL_DIR}"/*.sh 2>/dev/null || true
if [[ -d "${INSTALL_DIR}/sudoers-ops" ]]; then
    chmod 755 "${INSTALL_DIR}/sudoers-ops"/*.sh "${INSTALL_DIR}/sudoers-ops/_safe_fs.py" "${INSTALL_DIR}/sudoers-ops/_validate_compose.py" 2>/dev/null || true
    chown -R root:root "${INSTALL_DIR}/sudoers-ops" 2>/dev/null || true
fi
_harden_runtime_dirs() {
    local apps_dir="$1"
    local proxy_dir="$2"
    local state_dir="$3"
    local agent_user="$4"

    mkdir -p "$apps_dir" "${proxy_dir}/acme" "${state_dir}/.docker" "${state_dir}/tmp" 2>/dev/null || true
    chown "${agent_user}:${agent_user}" "$apps_dir" 2>/dev/null || true
    chmod 755 "$apps_dir" 2>/dev/null || true
    chown "${agent_user}:${agent_user}" "$proxy_dir" 2>/dev/null || true
    chown -R "${agent_user}:${agent_user}" "${proxy_dir}/acme" "$state_dir" 2>/dev/null || true
    chmod 751 "$proxy_dir" 2>/dev/null || true
    chmod 755 "${proxy_dir}/acme" 2>/dev/null || true
    chmod 700 "${state_dir}/tmp" 2>/dev/null || true
}

if [[ "$(id -u)" -eq 0 ]]; then
    mkdir -p /etc/logxal
    chown root:"$AGENT_USER" /etc/logxal 2>/dev/null || true
    chmod 750 /etc/logxal 2>/dev/null || true
    if [[ -f "${INSTALL_DIR}/release-public.key" ]]; then
        install -o root -g root -m 0644 "${INSTALL_DIR}/release-public.key" "$PUBLIC_KEY_FILE"
    fi

    _harden_runtime_dirs "/opt/logxal-apps" "/opt/logxal-proxy" "/var/lib/logxal" "$AGENT_USER"
elif [[ "${LOGXAL_UPDATE_TEST_HARDEN_DIRS:-0}" == "1" ]]; then
    _harden_runtime_dirs \
        "${LOGXAL_UPDATE_TEST_APPS_DIR}" \
        "${LOGXAL_UPDATE_TEST_PROXY_DIR}" \
        "${LOGXAL_UPDATE_TEST_STATE_DIR}" \
        "$(id -un)"
fi

# Sync canonical systemd unit when running as root
if [[ "$(id -u)" -eq 0 && -f "${INSTALL_DIR}/logxal-agent.service" ]]; then
    cp -f "${INSTALL_DIR}/logxal-agent.service" "$SERVICE_FILE"
    chmod 644 "$SERVICE_FILE"
    systemctl daemon-reload 2>/dev/null || true
fi

# Update pinned pip runtime dependencies inside existing venv (prefer hash-pinned requirements.lock)
info "Syncing pinned Python runtime dependencies..."
if [[ -x "${INSTALL_DIR}/venv/bin/pip" ]]; then
    "${INSTALL_DIR}/venv/bin/pip" freeze > "${ROLLBACK_DIR}/preupdate-freeze.txt" 2>/dev/null || true
    DEPS_MODIFIED=1
    if [[ -f "${INSTALL_DIR}/requirements.lock" ]]; then
        "${INSTALL_DIR}/venv/bin/pip" install -q --require-hashes -r "${INSTALL_DIR}/requirements.lock" || {
            error "Hash-verified dependency installation failed. Rolling back..."
            _rollback_update
            exit 1
        }
    else
        "${INSTALL_DIR}/venv/bin/pip" install -q -r "${INSTALL_DIR}/requirements.txt" || {
            error "Dependency installation failed. Rolling back..."
            _rollback_update
            exit 1
        }
    fi
fi

# Verify updated Python agent imports cleanly BEFORE finalizing config.env or scheduling restart
if [[ -x "${INSTALL_DIR}/venv/bin/python" ]]; then
    info "Running post-update Python import smoke-check..."
    if ! (
        if [[ ! -r /etc/logxal/config.env && -z "${LOGXAL_SERVER_ID:-}" ]]; then
            export LOGXAL_SERVER_ID="smoke-check-id"
            export LOGXAL_SERVER_TOKEN="smoke-check-token-123456"
        fi
        cd "$INSTALL_DIR"
        PYTHONPATH="$INSTALL_DIR" "${INSTALL_DIR}/venv/bin/python" -c "import agent, config, executor.poller, executor.runner, utils.ws_client"
    ); then
        error "Post-update Python import smoke-check failed. Rolling back..."
        _rollback_update
        exit 1
    fi
fi
trap - ERR

if [[ "$(id -u)" -eq 0 ]]; then
    if getent group docker >/dev/null 2>&1; then
        gpasswd -d "$AGENT_USER" docker 2>/dev/null || true
    fi
    if getent group adm >/dev/null 2>&1; then
        usermod -aG adm "$AGENT_USER" 2>/dev/null || true
    fi
    if getent group systemd-journal >/dev/null 2>&1; then
        usermod -aG systemd-journal "$AGENT_USER" 2>/dev/null || true
    fi
    if [[ -d /var/log/letsencrypt ]] && command -v setfacl >/dev/null 2>&1; then
        setfacl -m "u:${AGENT_USER}:rX" /var/log/letsencrypt 2>/dev/null || true
        setfacl -d -m "u:${AGENT_USER}:rX" /var/log/letsencrypt 2>/dev/null || true
        find /var/log/letsencrypt -maxdepth 2 -type f -exec setfacl -m "u:${AGENT_USER}:r" {} + 2>/dev/null || true
    fi
    # Ensure pinned Railpack CLI v0.44.0 is installed for zero-config BuildKit plans
    if ! command -v railpack >/dev/null 2>&1 && command -v curl >/dev/null 2>&1; then
        _RP_VER="v0.44.0"
        _RP_ARCH="$(uname -m)"
        case "$_RP_ARCH" in
            x86_64|amd64) _RP_TARGET="x86_64-unknown-linux-musl" ;;
            aarch64|arm64) _RP_TARGET="arm64-unknown-linux-musl" ;;
            *) _RP_TARGET="" ;;
        esac
        if [[ -n "$_RP_TARGET" ]]; then
            _RP_TAR="railpack-${_RP_VER}-${_RP_TARGET}.tar.gz"
            _RP_TMP="$(mktemp -d)"
            if curl -fsSL "https://github.com/railwayapp/railpack/releases/download/${_RP_VER}/${_RP_TAR}" -o "${_RP_TMP}/${_RP_TAR}" 2>/dev/null \
               && curl -fsSL "https://github.com/railwayapp/railpack/releases/download/${_RP_VER}/checksums.txt" -o "${_RP_TMP}/checksums.txt" 2>/dev/null; then
                if (cd "$_RP_TMP" && grep -F "  ${_RP_TAR}" checksums.txt | sha256sum -c - >/dev/null 2>&1); then
                    tar -xzf "${_RP_TMP}/${_RP_TAR}" -C "$_RP_TMP" 2>/dev/null || true
                    _RP_BIN="$(find "$_RP_TMP" -maxdepth 2 -type f -name railpack | head -n 1 || true)"
                    if [[ -n "$_RP_BIN" ]]; then
                        install -m 0755 "$_RP_BIN" /usr/local/bin/railpack 2>/dev/null || true
                    fi
                fi
            fi
            rm -rf "$_RP_TMP" 2>/dev/null || true
        fi
    fi
    # Clean legacy wildcard/bare-binary sudoers drop-ins superseded by sudoers-ops/ wrappers
    rm -f /etc/sudoers.d/logxal-security-audit 2>/dev/null || true
    if [[ -f /etc/sudoers.d/logxal ]]; then
        TMP_SUDOERS="$(mktemp /etc/sudoers.d/.logxal.tmp.XXXXXX)"
        cp -f /etc/sudoers.d/logxal "$TMP_SUDOERS"
        # AG-08: Strip legacy root pm2 rule if present on upgraded agents
        sed -i '/\/usr\/local\/bin\/pm2 restart all/d' "$TMP_SUDOERS" 2>/dev/null || true
        for _w_path in "${INSTALL_DIR}"/sudoers-ops/op_*.sh; do
            [[ -f "$_w_path" ]] || continue
            _w="$(basename "$_w_path")"
            _rule="logxal ALL=(root) NOPASSWD: ${INSTALL_DIR}/sudoers-ops/${_w}"
            if ! grep -Fqx "$_rule" "$TMP_SUDOERS" 2>/dev/null; then
                echo "$_rule" >> "$TMP_SUDOERS"
            fi
        done
        chown root:root "$TMP_SUDOERS"
        chmod 440 "$TMP_SUDOERS"
        if command -v visudo >/dev/null 2>&1; then
            if ! visudo -c -f "$TMP_SUDOERS" >/dev/null 2>&1; then
                rm -f "$TMP_SUDOERS"
                error "Staged sudoers validation failed (visudo -c). Refusing to overwrite /etc/sudoers.d/logxal."
                _rollback_update
                exit 1
            fi
        fi
        mv -f "$TMP_SUDOERS" /etc/sudoers.d/logxal
    fi
    # Lock install dir so unprivileged logxal daemon cannot modify agent code, venv, or updater scripts
    chown -R root:root "${INSTALL_DIR}" 2>/dev/null || true
    chmod -R go-w,a+rX "${INSTALL_DIR}" 2>/dev/null || true

    # AG-11: Remove non-root /etc/logxal/config_cache.json if present & seed root-owned /etc/logxal/service_allowlist.json
    if [[ -e "/etc/logxal/config_cache.json" ]]; then
        _cache_uid="$(stat -c '%u' /etc/logxal/config_cache.json 2>/dev/null || echo 1)"
        if [[ -L "/etc/logxal/config_cache.json" || "$_cache_uid" != "0" ]]; then
            rm -f /etc/logxal/config_cache.json 2>/dev/null || true
        fi
    fi
    _need_allowlist=0
    if [[ ! -f "/etc/logxal/service_allowlist.json" || -L "/etc/logxal/service_allowlist.json" ]]; then
        _need_allowlist=1
    else
        _al_uid="$(stat -c '%u' /etc/logxal/service_allowlist.json 2>/dev/null || echo 1)"
        [[ "$_al_uid" != "0" ]] && _need_allowlist=1
    fi
    if [[ "$_need_allowlist" -eq 1 && -x "${INSTALL_DIR}/venv/bin/python" ]]; then
        _TMP_ALLOWLIST="$(mktemp /tmp/logxal-allowlist.XXXXXX)"
        if PYTHONPATH="${INSTALL_DIR}" "${INSTALL_DIR}/venv/bin/python" - "$_TMP_ALLOWLIST" <<'PYEOF'
import json, sys
out_path = sys.argv[1]
units = {"logxal-agent"}
try:
    from collectors.service_detector import detect_services
    detected = detect_services() or {}
    for name, info in detected.items():
        if not isinstance(info, dict) or not info.get("detected") or str(name).startswith("_"):
            continue
        if info.get("manager_type") == "systemd" or str(info.get("identity_fingerprint", "")).startswith("systemd:"):
            clean = str(name).strip()
            if clean:
                units.add(clean.removesuffix(".service"))
except Exception:
    pass
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"allowed_units": sorted(units)}, fh, indent=2)
    fh.write("\n")
PYEOF
        then
            install -o root -g root -m 0644 "$_TMP_ALLOWLIST" /etc/logxal/service_allowlist.json 2>/dev/null || true
        fi
        rm -f "$_TMP_ALLOWLIST"
    fi
fi

# Update version in config (root:logxal 0640 preserved so daemon reads config without modifying it)
if grep -q "^LOGXAL_AGENT_VERSION=" "$CONFIG_FILE" 2>/dev/null; then
    if [[ "$(uname -s)" == "Darwin" ]]; then
        sed -i '' "s/^LOGXAL_AGENT_VERSION=.*/LOGXAL_AGENT_VERSION=${TARGET_VERSION}/" "$CONFIG_FILE"
    else
        sed -i "s/^LOGXAL_AGENT_VERSION=.*/LOGXAL_AGENT_VERSION=${TARGET_VERSION}/" "$CONFIG_FILE"
    fi
else
    printf '\nLOGXAL_AGENT_VERSION=%s\n' "$TARGET_VERSION" >> "$CONFIG_FILE"
fi
if [[ "$(id -u)" -eq 0 ]]; then
    chown root:"$AGENT_USER" "$CONFIG_FILE" 2>/dev/null || true
    chmod 640 "$CONFIG_FILE" 2>/dev/null || true
fi

# AG-19: strip legacy synchronous self-restart from install-docker.sh on existing hosts
DOCKER_INSTALLER="${INSTALL_DIR}/install-docker.sh"
if [[ -f "$DOCKER_INSTALLER" && ! -L "$DOCKER_INSTALLER" ]]; then
    if grep -q "systemctl restart logxal-agent" "$DOCKER_INSTALLER" 2>/dev/null; then
        TMP_DOCKER_INST="$(mktemp "${INSTALL_DIR}/.install-docker.sh.XXXXXX")"
        grep -v "systemctl restart logxal-agent" "$DOCKER_INSTALLER" > "$TMP_DOCKER_INST"
        chmod 755 "$TMP_DOCKER_INST"
        mv -f "$TMP_DOCKER_INST" "$DOCKER_INSTALLER"
    fi
fi

# PROD-03: ensure /usr/local/bin/logxal-agent wrapper supports uninstall/status/version
if [[ "$(id -u)" -eq 0 && -d /usr/local/bin ]]; then
    cat > /usr/local/bin/logxal-agent << EOF
#!/usr/bin/env bash
set -euo pipefail
case "\${1:-}" in
  uninstall)
    shift
    if [[ \${EUID:-0} -ne 0 ]]; then
      echo "ERROR: Please run as root: sudo logxal-agent uninstall" >&2
      exit 1
    fi
    if [[ -f "${INSTALL_DIR}/uninstall.sh" ]]; then
      exec bash "${INSTALL_DIR}/uninstall.sh" "\$@"
    elif [[ -f "/opt/logxal/uninstall.sh" ]]; then
      exec bash "/opt/logxal/uninstall.sh" "\$@"
    fi
    echo "ERROR: uninstall.sh not found under ${INSTALL_DIR}" >&2
    exit 1
    ;;
  status)
    shift
    exec systemctl status logxal-agent --no-pager "\$@"
    ;;
  *)
    exec ${INSTALL_DIR}/venv/bin/python ${INSTALL_DIR}/agent.py "\$@"
    ;;
esac
EOF
    chmod +x /usr/local/bin/logxal-agent
fi

mkdir -p "$LOG_DIR" 2>/dev/null || true
if [[ ! -L "$LOG_DIR" && ! -L "${LOG_DIR}/logxal-update.scheduled" ]]; then
    rm -f "${LOG_DIR}/logxal-update.scheduled"
fi
SUCCESS_FILE="${LOCK_DIR}/success_${TARGET_VERSION}.txt"
if [[ ! -L "$SUCCESS_FILE" ]]; then
    rm -f "$SUCCESS_FILE"
    echo "Updated to ${TARGET_VERSION} at $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$SUCCESS_FILE"
fi

info "Files updated. Scheduling service restart..."
rm -rf "$TMP_DIR"
if [[ "$USING_FLOCK" -ne 1 ]]; then
    rm -f "$LOCK_FILE"
fi
trap - EXIT

if [[ "$(id -u)" -eq 0 ]]; then
    systemctl reset-failed logxal-agent-restart 2>/dev/null || true
    systemd-run --no-block --collect --unit=logxal-agent-restart \
        --description="Restart logxal agent after update" \
        systemctl restart "$SERVICE_NAME"
fi

success "Update to ${TARGET_VERSION} completed successfully!"
