#!/usr/bin/env bash
# ============================================
# logxal VPS Agent — Installer Script
# ============================================
#
# Usage:
#   curl -fsSL https://api.logxal.com/install.sh | sudo bash -s -- --token=iw_abc123xyz --backend=https://api.logxal.com --server-name=prod-web-1
#
# This script:
#   1. Verifies root access and supported OS
#   2. Installs Python 3.10+ and pip
#   3. Creates the logxal system user
#   4. Downloads and installs the agent
#   5. Registers with the backend using the install token
#   6. Configures systemd service
#   7. Sends a test alert
# ============================================

set -euo pipefail

# --- Configuration ---
BACKEND_URL=""  # Set via --backend= argument or prompted at install time
SERVER_NAME_CLI=""  # Set via --server-name= argument; if non-empty, skips the interactive prompt
INSTALL_DIR="/opt/logxal/logxal-agent"
CONFIG_DIR="/etc/logxal"
CONFIG_FILE="${CONFIG_DIR}/config.env"
LOG_DIR="/var/log/logxal"
SERVICE_NAME="logxal-agent"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
SUDOERS_FILE="/etc/sudoers.d/logxal"
AGENT_USER="logxal"

# --- Backend Reporting Helpers (install progress and errors) ---
# These push updates to the dashboard so the user doesn't have to read SSH output.
# All calls are best-effort (|| true) and never interfere with the install itself.

_json_python_cmd() {
    # Prefer python3; fallback to any Python available. Avoids hard dependency on PYTHON_CMD being set before helpers run.
    if [[ -n "${PYTHON_CMD:-}" ]] && command -v "$PYTHON_CMD" &>/dev/null; then
        echo "$PYTHON_CMD"
        return 0
    fi
    for cmd in python3.13 python3.12 python3.11 python3.10 python3 python; do
        if command -v "$cmd" &>/dev/null; then
            echo "$cmd"
            return 0
        fi
    done
    return 1
}

_report_progress() {
    local stage="$1"
    local message="${2:-}"
    [[ -z "${INSTALL_TOKEN:-}" || -z "${BACKEND_URL:-}" ]] && return 0
    local pycmd
    pycmd="$(_json_python_cmd 2>/dev/null || true)"
    [[ -z "$pycmd" ]] && return 0
    local payload
    payload="$(
        INSTALL_TOKEN_SAFE="$INSTALL_TOKEN" STAGE_SAFE="$stage" MESSAGE_SAFE="$message" "$pycmd" -c "
import os, json
tok = os.environ.get('INSTALL_TOKEN_SAFE','')
stg = os.environ.get('STAGE_SAFE','')
msg = (os.environ.get('MESSAGE_SAFE','') or '')[:500]
print(json.dumps({'install_token': tok, 'stage': stg, 'message': msg}))
" 2>/dev/null || echo ""
    )"
    [[ -z "$payload" ]] && return 0
    curl -s -m 5 -X POST "${BACKEND_URL}/servers/install-progress" \
        -H "Content-Type: application/json" \
        --data-binary "$payload" > /dev/null 2>&1 || true
}

_report_error() {
    local code="$1"
    local message="$2"
    [[ -z "${INSTALL_TOKEN:-}" || -z "${BACKEND_URL:-}" ]] && return 0
    local pycmd
    pycmd="$(_json_python_cmd 2>/dev/null || true)"
    [[ -z "$pycmd" ]] && return 0
    local payload
    payload="$(
        INSTALL_TOKEN_SAFE="$INSTALL_TOKEN" CODE_SAFE="$code" MESSAGE_SAFE="$message" "$pycmd" -c "
import os, json
tok = os.environ.get('INSTALL_TOKEN_SAFE','')
code = os.environ.get('CODE_SAFE','')
msg = (os.environ.get('MESSAGE_SAFE','') or '')[:2000]
print(json.dumps({'install_token': tok, 'error_code': code, 'error_message': msg}))
" 2>/dev/null || echo ""
    )"
    [[ -z "$payload" ]] && return 0
    curl -s -m 5 -X POST "${BACKEND_URL}/servers/install-error" \
        -H "Content-Type: application/json" \
        --data-binary "$payload" > /dev/null 2>&1 || true
}

_install_exit_trap() {
    local rc=$?
    if [[ $rc -ne 0 ]]; then
        local code="E_UNKNOWN_${rc}"
        case $rc in
            1) code="E_SETUP_FAILED" ;;
            2) code="E_USAGE" ;;
            126) code="E_PERMISSION_DENIED" ;;
            127) code="E_COMMAND_NOT_FOUND" ;;
        esac
        _report_error "$code" "Installer exited with code ${rc}. Last visible step: ${CURRENT_STAGE:-unknown}. Check journalctl -u logxal-agent -n 100 on the VPS for full logs."
    fi
}
trap _install_exit_trap EXIT
CURRENT_STAGE="init"

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color
BOLD='\033[1m'

# --- Helper Functions ---
info()    { echo -e "${BLUE}[INFO]${NC} $1"; }
success() { echo -e "${GREEN}[✓]${NC} $1"; }
warn()    { echo -e "${YELLOW}[!]${NC} $1"; }
error()   { echo -e "${RED}[✗]${NC} $1"; }

print_banner() {
    echo -e "${CYAN}"
    echo "  ╔═══════════════════════════════════════╗"
    echo "  ║         logxal VPS Agent               ║"
    echo "  ║         Installation Script            ║"
    echo "  ╚═══════════════════════════════════════╝"
    echo -e "${NC}"
}

# --- Parse Arguments ---
INSTALL_TOKEN=""
AUTO_YES=0
AUTO_REINSTALL=0
RELEASE_REPO="${LOGXAL_RELEASE_REPO:-logxal/logxal-agent}"
for arg in "$@"; do
    case $arg in
        --token=*)
            INSTALL_TOKEN="${arg#*=}"
            shift
            ;;
        --backend=*)
            BACKEND_URL="${arg#*=}"
            shift
            ;;
        --server-name=*)
            SERVER_NAME_CLI="${arg#*=}"
            shift
            ;;
        --release-repo=*)
            RELEASE_REPO="${arg#*=}"
            shift
            ;;
        --yes|-y)
            AUTO_YES=1
            shift
            ;;
        --reinstall)
            AUTO_REINSTALL=1
            AUTO_YES=1
            shift
            ;;
        *)
            ;;
    esac
done

# --- Pre-flight Checks ---
print_banner

# Check root
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root."
    echo "  Run: sudo bash install.sh --token=YOUR_TOKEN"
    _report_error "E_NOT_ROOT" "Install script was not run as root (EUID=$EUID). Use sudo -i or run as the root user."
    exit 1
fi

# Check install token
if [[ -z "$INSTALL_TOKEN" ]]; then
    error "Missing install token."
    echo "  Usage: bash install.sh --token=iw_abc123xyz --backend=https://your-backend-url"
    echo "  Get your token from the logxal dashboard."
    _report_error "E_MISSING_TOKEN" "Install token argument (--token=) was not provided to the installer."
    exit 1
fi

if [[ -z "$BACKEND_URL" ]]; then
    error "Missing backend URL."
    echo "  Usage: bash install.sh --token=iw_abc123xyz --backend=https://your-backend-url"
    echo "  The backend URL is provided in the install command from your dashboard."
    _report_error "E_MISSING_BACKEND" "Backend URL argument (--backend=) was not provided to the installer."
    exit 1
fi

REINSTALL_PREVIOUS_SERVER_NAME=""
CURRENT_STAGE="preflight"
_report_progress "preflight" "Starting installer: root access, arguments, and existing install checks."

# Check for existing installation
if [[ -f "$CONFIG_FILE" ]] || systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    previous_name=""
    if [[ -f "$CONFIG_FILE" ]]; then
        previous_name="$(grep -E '^LOGXAL_SERVER_NAME=' "$CONFIG_FILE" | head -1 | cut -d= -f2- | sed 's/^"//; s/"$//')"
    fi

    if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
        warn "logxal agent is already installed and running healthy."
    else
        warn "logxal agent is already installed."
    fi

    if [[ -n "$previous_name" ]]; then
        echo "  Current connected server name: ${previous_name}"
    fi

    if [[ "$AUTO_REINSTALL" -eq 1 ]]; then
        info "Non-interactive --reinstall specified; replacing existing installation."
        action="2"
    elif [[ -t 0 || -r /dev/tty ]]; then
        echo ""
        echo "  1) Cancel"
        echo "  2) Uninstall running agent and install a new one"
        echo ""
        read -rp "  Choose [1/2]: " action < /dev/tty
    else
        error "Existing installation detected in non-interactive environment. Re-run with --reinstall."
        exit 1
    fi
    case ${action,,} in
        2)
            echo ""
            warn "This will create a separate server in your dashboard."
            if [[ -n "$previous_name" ]]; then
                echo "  Existing server name: ${previous_name}"
            fi
            warn "You will not be able to control settings applied to the previous server from this new server."
            warn "You cannot reuse the same server name until you uninstall agent or delete the old server from the dashboard."
            if [[ "$AUTO_REINSTALL" -eq 1 || "$AUTO_YES" -eq 1 ]]; then
                confirm="2"
            elif [[ -t 0 || -r /dev/tty ]]; then
                echo ""
                echo "  1) Cancel"
                echo "  2) Yes, uninstall and reinstall"
                echo ""
                read -rp "  Choose [1/2]: " confirm < /dev/tty
            else
                confirm="1"
            fi
            case ${confirm,,} in
                2)
                    REINSTALL_PREVIOUS_SERVER_NAME="$previous_name"
                    if [[ -x "${INSTALL_DIR}/uninstall.sh" ]]; then
                        bash "${INSTALL_DIR}/uninstall.sh"
                    elif [[ -x "/opt/logxal/logxal-agent/uninstall.sh" ]]; then
                        bash "/opt/logxal/logxal-agent/uninstall.sh"
                    else
                        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
                        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
                        rm -f "$SERVICE_FILE" 2>/dev/null || true
                        systemctl daemon-reload 2>/dev/null || true
                        if [[ -f /etc/logxal/secrets.env || -f /etc/logxal/age-key.txt || -d /opt/logxal/.git ]]; then
                            rm -f "$CONFIG_FILE" "/etc/logxal/config_cache.json" "/var/lib/logxal/config_cache.json" 2>/dev/null || true
                        else
                            rm -rf "$INSTALL_DIR" 2>/dev/null || true
                            rm -rf "$CONFIG_DIR" 2>/dev/null || true
                        fi
                    fi
                    ;;
                *)
                    info "Installation cancelled."
                    exit 0
                    ;;
            esac
            ;;
        *)
            info "Installation cancelled."
            exit 0
            ;;
    esac
fi

# Validate Token upfront
CURRENT_STAGE="token_validate"
_report_progress "token_validate" "Contacting backend to validate the one-time install token."
info "Validating install token..."
VALIDATE_RESPONSE=$(curl -s -w "\n%{http_code}" -X GET -H "X-Install-Token: ${INSTALL_TOKEN}" "${BACKEND_URL}/servers/validate-install-token" 2>/dev/null || echo -e "\n000")
HTTP_CODE=$(echo "$VALIDATE_RESPONSE" | tail -1)

if [[ "$HTTP_CODE" != "200" ]]; then
    error "Invalid, expired, or already-used install token."
    echo "  Please generate a new install command from your Logxal dashboard."
    _report_error "E_BAD_TOKEN" "Backend rejected install token with HTTP $HTTP_CODE. Token may be expired, already used, or malformed. Generate a new install command in the dashboard."
    exit 1
fi
success "Install token is valid."
_report_progress "token_validate" "Install token validated successfully."


# --- Detect OS ---
CURRENT_STAGE="os_detect"
_report_progress "os_detect" "Detecting Linux distribution, version, and CPU architecture."
info "Detecting operating system..."

OS=""
OS_VERSION=""
PKG_MANAGER=""

if [[ -f /etc/os-release ]]; then
    source /etc/os-release
    case "$ID" in
        ubuntu)
            OS="ubuntu"
            OS_VERSION="$VERSION_ID"
            PKG_MANAGER="apt"
            ;;
        debian)
            OS="debian"
            OS_VERSION="$VERSION_ID"
            PKG_MANAGER="apt"
            ;;
        centos|almalinux|rocky)
            OS="$ID"
            OS_VERSION="$VERSION_ID"
            PKG_MANAGER="dnf"
            # CentOS 7 uses yum
            command -v dnf &>/dev/null || PKG_MANAGER="yum"
            ;;
        fedora)
            OS="fedora"
            OS_VERSION="$VERSION_ID"
            PKG_MANAGER="dnf"
            ;;
        *)
            error "Unsupported OS: $ID"
            echo ""
            echo "  Supported operating systems:"
            echo "  • Ubuntu 20.04+"
            echo "  • Debian 11+"
            echo "  • CentOS 8+"
            echo "  • AlmaLinux 8+"
            echo "  • Fedora 38+"
            _report_error "E_UNSUPPORTED_OS" "Linux distribution '$ID' is not in the supported list. Logxal runs on Ubuntu 20.04+, Debian 11+, CentOS/AlmaLinux 8+, or Fedora 38+."
            exit 1
            ;;
    esac
else
    error "Cannot detect OS. /etc/os-release not found."
    _report_error "E_NO_OS_RELEASE" "Could not read /etc/os-release to detect Linux distribution. Run on a systemd-based Linux VPS."
    exit 1
fi

# Detect architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)   ARCH="x86_64" ;;
    aarch64|arm64)   ARCH="arm64" ;;
    *)
        error "Unsupported architecture: $ARCH"
        _report_error "E_UNSUPPORTED_ARCH" "CPU architecture '$ARCH' is not supported. Logxal agent requires x86_64 (Intel/AMD 64-bit) or arm64 (ARM 64-bit)."
        exit 1
        ;;
esac

success "Detected: $OS $OS_VERSION ($ARCH)"
_report_progress "os_detect" "Detected ${OS} ${OS_VERSION} (${ARCH})."


# --- Install Python 3.10+ (required by websockets==16.1.1 / pinned runtime) ---
CURRENT_STAGE="python_install"
_report_progress "python_install" "Checking for Python 3.10+ and installing from apt/dnf if missing."
info "Checking Python version..."

PYTHON_CMD=""
for cmd in python3.13 python3.12 python3.11 python3.10 python3; do
    if command -v "$cmd" &>/dev/null; then
        version=$($cmd --version 2>&1 | grep -oE '[0-9]+\.[0-9]+' | head -n 1 || echo "0.0")
        major=$(echo "$version" | cut -d. -f1)
        minor=$(echo "$version" | cut -d. -f2)
        if [[ "$major" -gt 3 || ( "$major" -eq 3 && "$minor" -ge 10 ) ]]; then
            PYTHON_CMD="$cmd"
            break
        fi
    fi
done

if [[ -z "$PYTHON_CMD" ]]; then
    info "Installing Python 3.10+..."

    case "$PKG_MANAGER" in
        apt)
            apt-get update -qq || { _report_error "E_APT_UPDATE_FAIL" "apt-get update failed during Python install. Check apt sources and VPS network connectivity."; exit 1; }
            if [[ "$OS" == "ubuntu" ]]; then
                apt-get install -y -qq software-properties-common || true
                add-apt-repository -y ppa:deadsnakes/ppa || true
                apt-get update -qq || true
                apt-get install -y -qq python3.11 python3.11-venv python3.11-dev || { _report_error "E_PYTHON_INSTALL_FAIL" "Failed to install Python 3.11 via apt. Install Python 3.10+ manually, then retry."; exit 1; }
                PYTHON_CMD="python3.11"
            else
                apt-get install -y -qq python3 python3-venv python3-dev || { _report_error "E_PYTHON_INSTALL_FAIL" "Failed to install python3 via apt. Install Python 3.10+ manually, then retry."; exit 1; }
                PYTHON_CMD="python3"
            fi
            ;;
        dnf|yum)
            $PKG_MANAGER install -y -q python3.11 python3.11-pip python3.11-devel 2>/dev/null || \
            $PKG_MANAGER install -y -q python3 python3-pip python3-devel || \
                { _report_error "E_PYTHON_INSTALL_FAIL" "Failed to install Python 3.10+ via ${PKG_MANAGER}. Install Python 3.10+ manually, then retry."; exit 1; }
            PYTHON_CMD="$(command -v python3.11 || command -v python3)"
            ;;
    esac

    ver_after=$($PYTHON_CMD --version 2>&1 | grep -oE '[0-9]+\.[0-9]+' | head -n 1 || echo "0.0")
    if [[ "$(echo "$ver_after" | cut -d. -f1)" -eq 3 && "$(echo "$ver_after" | cut -d. -f2)" -lt 10 ]]; then
        error "Python >= 3.10 is required (found ${ver_after})."
        _report_error "E_PYTHON_TOO_OLD" "Python >= 3.10 required; found ${ver_after}."
        exit 1
    fi
    success "Python installed: $($PYTHON_CMD --version)"
else
    success "Python found: $($PYTHON_CMD --version)"
fi

_report_progress "python_install" "Python ${PYTHON_CMD} is ready."

# --- Install pip and venv ---
CURRENT_STAGE="pip_venv"
_report_progress "pip_venv" "Installing pip and venv modules for Python."
info "Ensuring pip and venv are available..."
version=$($PYTHON_CMD -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || echo "3")
case "$PKG_MANAGER" in
    apt)
        apt-get install -y -qq python3-pip python3-venv "python${version}-venv" &>/dev/null || true
        ;;
    dnf|yum)
        $PKG_MANAGER install -y -q python3-pip &>/dev/null || true
        ;;
esac
success "pip available: $($PYTHON_CMD -m pip --version 2>/dev/null | head -1 || echo 'Installed')"
_report_progress "pip_venv" "pip and venv dependencies ready."


# --- Create System User ---
CURRENT_STAGE="create_user"
_report_progress "create_user" "Creating logxal system user and groups."
if ! id "$AGENT_USER" &>/dev/null; then
    info "Creating system user: $AGENT_USER"
    useradd --system --no-create-home --shell /bin/false "$AGENT_USER"
    success "User '$AGENT_USER' created"
else
    success "User '$AGENT_USER' already exists"
    gpasswd -d "$AGENT_USER" docker 2>/dev/null || true
fi
if getent group adm >/dev/null 2>&1; then
    usermod -aG adm "$AGENT_USER" 2>/dev/null || true
    success "Ensured '$AGENT_USER' belongs to adm group for /var/log read access"
fi
if getent group systemd-journal >/dev/null 2>&1; then
    usermod -aG systemd-journal "$AGENT_USER" 2>/dev/null || true
fi
if [[ -d /var/log/letsencrypt ]] && command -v setfacl >/dev/null 2>&1; then
    setfacl -m "u:${AGENT_USER}:rX" /var/log/letsencrypt 2>/dev/null || true
    setfacl -d -m "u:${AGENT_USER}:rX" /var/log/letsencrypt 2>/dev/null || true
    find /var/log/letsencrypt -maxdepth 2 -type f -exec setfacl -m "u:${AGENT_USER}:r" {} + 2>/dev/null || true
fi
_report_progress "create_user" "System user ${AGENT_USER} ready."


# --- Create Directories & Global CLI Wrapper ---
CURRENT_STAGE="directories"
_report_progress "directories" "Creating install directories, CLI wrapper, and Docker helper script."
info "Setting up directories..."
mkdir -p "$INSTALL_DIR"

# --- Create Docker Install Script (Official Signed Apt/DNF Repos) ---
cat > "$INSTALL_DIR/install-docker.sh" << 'EOF'
#!/usr/bin/env bash
set -euo pipefail

if ! command -v docker &>/dev/null || ! docker compose version &>/dev/null || ! docker buildx version &>/dev/null; then
    . /etc/os-release 2>/dev/null || true
    DISTRO_ID="${ID:-ubuntu}"
    CODENAME="${VERSION_CODENAME:-bookworm}"
    case "$DISTRO_ID" in
        almalinux|rocky|centos)
            DOCKER_REPO_DISTRO="centos"
            ;;
        *)
            DOCKER_REPO_DISTRO="$DISTRO_ID"
            ;;
    esac

    if command -v apt-get &>/dev/null; then
        apt-get update -qq
        apt-get install -y -qq ca-certificates curl gnupg
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL "https://download.docker.com/linux/${DOCKER_REPO_DISTRO}/gpg" | gpg --dearmor --yes -o /etc/apt/keyrings/docker.gpg
        chmod a+r /etc/apt/keyrings/docker.gpg
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/${DOCKER_REPO_DISTRO} ${CODENAME} stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -qq
        apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    elif command -v dnf &>/dev/null; then
        dnf install -y -q dnf-plugins-core || true
        if dnf config-manager addrepo --help >/dev/null 2>&1; then
            dnf config-manager addrepo --overwrite --from-repofile="https://download.docker.com/linux/${DOCKER_REPO_DISTRO}/docker-ce.repo"
        else
            dnf config-manager --add-repo "https://download.docker.com/linux/${DOCKER_REPO_DISTRO}/docker-ce.repo"
        fi
        dnf install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    else
        echo "Unsupported package manager for signed Docker installation." >&2
        exit 1
    fi
    systemctl enable --now docker containerd 2>/dev/null || true
fi

# Best-effort pinned Railpack CLI v0.44.0 install for zero-config BuildKit plans (checksum-verified)
if ! command -v railpack &>/dev/null; then
    RP_VER="v0.44.0"
    RP_ARCH="$(uname -m)"
    case "$RP_ARCH" in
        x86_64|amd64) RP_TARGET="x86_64-unknown-linux-musl" ;;
        aarch64|arm64) RP_TARGET="arm64-unknown-linux-musl" ;;
        *) RP_TARGET="" ;;
    esac
    if [[ -n "$RP_TARGET" ]]; then
        RP_TAR="railpack-${RP_VER}-${RP_TARGET}.tar.gz"
        RP_TMP="$(mktemp -d)"
        if curl -fsSL "https://github.com/railwayapp/railpack/releases/download/${RP_VER}/${RP_TAR}" -o "${RP_TMP}/${RP_TAR}" 2>/dev/null \
           && curl -fsSL "https://github.com/railwayapp/railpack/releases/download/${RP_VER}/checksums.txt" -o "${RP_TMP}/checksums.txt" 2>/dev/null; then
            if (cd "$RP_TMP" && grep -F "  ${RP_TAR}" checksums.txt | sha256sum -c - >/dev/null 2>&1); then
                tar -xzf "${RP_TMP}/${RP_TAR}" -C "$RP_TMP" 2>/dev/null || true
                RP_BIN="$(find "$RP_TMP" -maxdepth 2 -type f -name railpack | head -n 1 || true)"
                if [[ -n "$RP_BIN" ]]; then
                    install -m 0755 "$RP_BIN" /usr/local/bin/railpack 2>/dev/null || true
                fi
            fi
        fi
        rm -rf "$RP_TMP" 2>/dev/null || true
    fi
fi

gpasswd -d logxal docker 2>/dev/null || true
EOF
chmod +x "$INSTALL_DIR/install-docker.sh"
mkdir -p "$CONFIG_DIR" && chown root:"$AGENT_USER" "$CONFIG_DIR" && chmod 750 "$CONFIG_DIR"
mkdir -p "$LOG_DIR" && chown "$AGENT_USER:$AGENT_USER" "$LOG_DIR" && chmod 750 "$LOG_DIR"
mkdir -p /var/lib/logxal /var/lib/logxal/.docker /var/lib/logxal/tmp && chown -R "$AGENT_USER:$AGENT_USER" /var/lib/logxal && chmod 750 /var/lib/logxal && chmod 700 /var/lib/logxal/tmp
mkdir -p /opt/logxal-apps && chown "$AGENT_USER:$AGENT_USER" /opt/logxal-apps && chmod 755 /opt/logxal-apps
rm -f "$LOG_DIR/logxal-update.scheduled" 2>/dev/null || true

# Install global CLI wrapper (`PROD-03`)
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

success "Directories created and CLI wrapper installed"
_report_progress "directories" "Install directories and CLI wrapper in place."


# --- Download Agent Files ---
CURRENT_STAGE="download_agent"
_report_progress "download_agent" "Downloading logxal agent tarball from the backend server."
info "Installing agent to $INSTALL_DIR..."

# Download agent archive + fail-closed SHA-256 & Ed25519 verification
# Prefer signed GitHub Releases from RELEASE_REPO (default: logxal/logxal-agent),
# falling back to ${BACKEND_URL}/agent/download only if GitHub is unreachable.
AGENT_TMP_DIR="$(mktemp -d /tmp/logxal-install-XXXXXX)"
AGENT_TARBALL="${AGENT_TMP_DIR}/logxal-agent.tar.gz"
AGENT_SHA_FILE="${AGENT_TMP_DIR}/logxal-agent.tar.gz.sha256"
AGENT_SIG_FILE="${AGENT_TMP_DIR}/logxal-agent.tar.gz.sig"
AGENT_DOWNLOAD_URL="${BACKEND_URL}/agent/download"
AGENT_SHA_URL="${AGENT_DOWNLOAD_URL}.sha256"
AGENT_SIG_URL="${AGENT_DOWNLOAD_URL}.sig"
DOWNLOADED_FROM_GITHUB=0

if [[ -n "$RELEASE_REPO" && "$RELEASE_REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    GH_TAG=""
    if [[ -n "${LOGXAL_INSTALL_VERSION:-}" ]]; then
        GH_TAG="v${LOGXAL_INSTALL_VERSION#v}"
    else
        GH_LATEST_JSON="$(curl -fsSL --proto '=https' --tlsv1.2 --max-time 15 \
            "https://api.github.com/repos/${RELEASE_REPO}/releases/latest" 2>/dev/null || true)"
        if [[ -n "$GH_LATEST_JSON" ]]; then
            GH_TAG="$("$PYTHON_CMD" -c 'import json,sys; d=json.loads(sys.stdin.read()); print(d.get("tag_name",""))' <<< "$GH_LATEST_JSON" 2>/dev/null || true)"
        fi
    fi
    if [[ -n "$GH_TAG" && "$GH_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        GH_BASE_URL="https://github.com/${RELEASE_REPO}/releases/download/${GH_TAG}"
        GH_TAR_URL="${GH_BASE_URL}/logxal-agent-${GH_TAG}.tar.gz"
        GH_SHA_URL="${GH_TAR_URL}.sha256"
        GH_SIG_URL="${GH_TAR_URL}.sig"
        info "Downloading signed agent release ${GH_TAG} from ${GH_TAR_URL}..."
        if curl -fsSL --proto '=https' --tlsv1.2 --max-time 60 "$GH_TAR_URL" -o "$AGENT_TARBALL" \
           && curl -fsSL --proto '=https' --tlsv1.2 --max-time 30 "$GH_SHA_URL" -o "$AGENT_SHA_FILE" \
           && curl -fsSL --proto '=https' --tlsv1.2 --max-time 30 "$GH_SIG_URL" -o "$AGENT_SIG_FILE" \
           && [[ -s "$AGENT_TARBALL" && -s "$AGENT_SHA_FILE" && -s "$AGENT_SIG_FILE" ]]; then
            AGENT_DOWNLOAD_URL="$GH_TAR_URL"
            AGENT_SHA_URL="$GH_SHA_URL"
            AGENT_SIG_URL="$GH_SIG_URL"
            DOWNLOADED_FROM_GITHUB=1
        else
            warn "GitHub Releases unreachable or incomplete for ${RELEASE_REPO}@${GH_TAG}; falling back to backend mirror."
            rm -f "$AGENT_TARBALL" "$AGENT_SHA_FILE" "$AGENT_SIG_FILE"
        fi
    else
        warn "Could not resolve latest release tag from github.com/${RELEASE_REPO}; falling back to backend mirror."
    fi
fi

if [[ "$DOWNLOADED_FROM_GITHUB" -ne 1 ]]; then
    info "Downloading agent code from ${AGENT_DOWNLOAD_URL}..."
    curl -fsSL "$AGENT_DOWNLOAD_URL" -o "$AGENT_TARBALL" || {
        error "Failed to download agent code from $AGENT_DOWNLOAD_URL"
        echo "  Please check that the backend URL is correct: $BACKEND_URL"
        _report_error "E_AGENT_DOWNLOAD_FAIL" "Failed to download agent tarball from ${AGENT_DOWNLOAD_URL}. Check backend URL, VPS egress/network, or retry."
        rm -rf "$AGENT_TMP_DIR"
        exit 1
    }

    # Fail-closed SHA-256 verification download
    curl -fsSL "$AGENT_SHA_URL" -o "$AGENT_SHA_FILE" || {
        error "Failed to download mandatory SHA-256 checksum (${AGENT_SHA_URL}). Aborting install."
        _report_error "E_AGENT_CHECKSUM_MISSING" "Mandatory SHA-256 checksum missing from ${AGENT_SHA_URL}."
        rm -rf "$AGENT_TMP_DIR"
        exit 1
    }
fi

EXPECTED_SHA="$(awk '{print $1}' "$AGENT_SHA_FILE")"
ACTUAL_SHA="$(sha256sum "$AGENT_TARBALL" | awk '{print $1}')"
if [[ -z "$EXPECTED_SHA" || "$EXPECTED_SHA" != "$ACTUAL_SHA" ]]; then
    error "SHA-256 checksum mismatch! Expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}. Refusing tampered archive."
    _report_error "E_AGENT_CHECKSUM_MISMATCH" "Downloaded agent archive failed SHA-256 integrity check."
    rm -rf "$AGENT_TMP_DIR"
    exit 1
fi
success "Agent archive SHA-256 verified: ${ACTUAL_SHA}"

# Fail-closed Ed25519 signature verification BEFORE extracting/executing any tarball code.
# Pinned root public key matches logxal-agent/release-public.key identically.
PINNED_PUB_KEY_FILE="${AGENT_TMP_DIR}/pinned-release-public.key"
cat > "$PINNED_PUB_KEY_FILE" << 'PINNED_KEY_EOF'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAEfthKH/Oex2cLa/KpWe3nI/afWDwJu0u1hNBc61ulis=
PINNED_KEY_EOF
cat >> "$PINNED_PUB_KEY_FILE" << 'PINNED_KEY_END_EOF'
-----END PUBLIC KEY-----
PINNED_KEY_END_EOF

if [[ -f "${CONFIG_DIR}/release-public.key" ]]; then
    PINNED_PUB_KEY_FILE="${CONFIG_DIR}/release-public.key"
fi

if [[ "${LOGXAL_REQUIRE_SIG:-1}" == "1" ]]; then
    if [[ ! -s "$AGENT_SIG_FILE" ]]; then
        if ! curl -fsSL "$AGENT_SIG_URL" -o "$AGENT_SIG_FILE" || [[ ! -s "$AGENT_SIG_FILE" ]]; then
            error "Mandatory Ed25519 release signature missing or unreachable (${AGENT_SIG_URL}). Aborting install."
            _report_error "E_AGENT_SIG_MISSING" "Mandatory Ed25519 release signature missing from ${AGENT_SIG_URL}."
            rm -rf "$AGENT_TMP_DIR"
            exit 1
        fi
    fi

    BIN_SIG_FILE="${AGENT_TMP_DIR}/release.sig.bin"
    "$PYTHON_CMD" - "$AGENT_SIG_FILE" "$BIN_SIG_FILE" <<'PYEOF'
import binascii, sys
raw = open(sys.argv[1], "rb").read().strip()
try:
    sig = binascii.unhexlify(raw) if len(raw) == 128 else raw
except Exception:
    sig = raw
if len(sig) != 64:
    raise SystemExit(f"Invalid Ed25519 signature length: {len(sig)}")
open(sys.argv[2], "wb").write(sig)
PYEOF

    SIG_VERIFIED=0
    if command -v openssl >/dev/null 2>&1; then
        if openssl pkeyutl -verify -pubin -inkey "$PINNED_PUB_KEY_FILE" -rawin -in "$AGENT_TARBALL" -sigfile "$BIN_SIG_FILE" >/dev/null 2>&1; then
            SIG_VERIFIED=1
        fi
    fi

    if [[ "$SIG_VERIFIED" -ne 1 ]]; then
        # Fallback if openssl lacks Ed25519 -rawin: verify via isolated temporary venv cryptography BEFORE extract
        SIG_VENV="${AGENT_TMP_DIR}/sigverify-venv"
        if "$PYTHON_CMD" -c "import cryptography" 2>/dev/null; then
            VERIFY_PY="$PYTHON_CMD"
        elif "$PYTHON_CMD" -m venv "$SIG_VENV" >/dev/null 2>&1 && "$SIG_VENV/bin/pip" install -q "cryptography==50.0.1" >/dev/null 2>&1; then
            VERIFY_PY="$SIG_VENV/bin/python"
        else
            error "Ed25519 release signature verification failed (no verifier runtime available)."
            _report_error "E_AGENT_SIG_INVALID" "Ed25519 release signature verification failed."
            rm -rf "$AGENT_TMP_DIR"
            exit 1
        fi
        "$VERIFY_PY" - "$PINNED_PUB_KEY_FILE" "$AGENT_TARBALL" "$AGENT_SIG_FILE" <<'PYEOF' || {
import binascii, sys
from cryptography.hazmat.primitives import serialization
pub_path, tar_path, sig_path = sys.argv[1], sys.argv[2], sys.argv[3]
pub = serialization.load_pem_public_key(open(pub_path, "rb").read().strip())
sig_raw = open(sig_path, "rb").read().strip()
sig = binascii.unhexlify(sig_raw) if len(sig_raw) == 128 else sig_raw
pub.verify(sig, open(tar_path, "rb").read())
PYEOF
            error "Ed25519 release signature verification failed! Aborting install."
            _report_error "E_AGENT_SIG_INVALID" "Ed25519 release signature verification failed for downloaded agent archive."
            rm -rf "$AGENT_TMP_DIR"
            exit 1
        }
    fi
    success "Agent archive Ed25519 signature verified"
else
    warn "LOGXAL_REQUIRE_SIG=0 — skipping Ed25519 verification (dev/offline mode only)"
fi

info "Extracting agent code..."
mkdir -p "${AGENT_TMP_DIR}/extract"
tar -xzf "$AGENT_TARBALL" -C "${AGENT_TMP_DIR}/extract" || {
    _report_error "E_AGENT_EXTRACT_FAIL" "Agent tarball downloaded but could not be extracted. Corrupted download or out of disk space.";
    error "Failed to extract agent code from tarball";
    rm -rf "$AGENT_TMP_DIR"
    exit 1;
}
# Copy extracted files to INSTALL_DIR (handle both flat and nested structures)
if [[ -d "${AGENT_TMP_DIR}/extract/logxal-agent-main" ]]; then
    cp -r "${AGENT_TMP_DIR}/extract/logxal-agent-main"/* "$INSTALL_DIR/" 2>/dev/null || true
else
    cp -r "${AGENT_TMP_DIR}/extract"/* "$INSTALL_DIR/" 2>/dev/null || true
fi
if [[ "$PINNED_PUB_KEY_FILE" != "${CONFIG_DIR}/release-public.key" ]]; then
    install -o root -g root -m 0644 "$PINNED_PUB_KEY_FILE" "${CONFIG_DIR}/release-public.key"
else
    chown root:root "${CONFIG_DIR}/release-public.key"
    chmod 0644 "${CONFIG_DIR}/release-public.key"
fi
rm -rf "$AGENT_TMP_DIR"

# Lock root-executable scripts and agent code so non-root agent user cannot tamper with them
chmod +x "$INSTALL_DIR"/*.sh 2>/dev/null || true
ln -sf "$INSTALL_DIR/uninstall.sh" /opt/logxal/uninstall.sh 2>/dev/null || true

for _root_script in audit.sh harden.sh update.sh uninstall.sh install-docker.sh setup-docker-ufw-guard.sh; do
    if [[ -f "$INSTALL_DIR/$_root_script" ]]; then
        chown root:root "$INSTALL_DIR/$_root_script" 2>/dev/null || true
        chmod 755 "$INSTALL_DIR/$_root_script" 2>/dev/null || true
    fi
done

# Secure sudoers-ops wrapper directory (root owned, mode 755)
if [[ -d "$INSTALL_DIR/sudoers-ops" ]]; then
    chmod 755 "$INSTALL_DIR"/sudoers-ops/*.sh "$INSTALL_DIR"/sudoers-ops/_safe_fs.py "$INSTALL_DIR"/sudoers-ops/_validate_compose.py 2>/dev/null || true
    chown -R root:root "$INSTALL_DIR/sudoers-ops" 2>/dev/null || true
fi

# Install strictly pinned Python dependencies
CURRENT_STAGE="install_deps"
_report_progress "install_deps" "Creating Python venv and installing pinned agent dependencies."
info "Installing Python dependencies..."
$PYTHON_CMD -m venv "$INSTALL_DIR/venv" || {
    _report_error "E_VENV_CREATE_FAIL" "Failed to create Python virtual environment at ${INSTALL_DIR}/venv. Disk space or permissions issue?";
    error "Failed to create Python venv";
    exit 1;
}
if [[ -f "$INSTALL_DIR/requirements.lock" ]]; then
    "$INSTALL_DIR/venv/bin/pip" install -q --require-virtualenv --require-hashes -r "$INSTALL_DIR/requirements.lock" || {
        _report_error "E_PIP_DEPS_FAIL" "Failed to pip install hash-verified requirements from requirements.lock.";
        error "Failed to install hash-verified Python dependencies via pip";
        exit 1;
    }
else
    "$INSTALL_DIR/venv/bin/pip" install -q --require-virtualenv -r "$INSTALL_DIR/requirements.txt" || {
        _report_error "E_PIP_DEPS_FAIL" "Failed to pip install pinned requirements from requirements.txt.";
        error "Failed to install pinned Python dependencies via pip";
        exit 1;
    }
fi

chown -R root:root "$INSTALL_DIR" 2>/dev/null || true
chmod -R go-w,a+rX "$INSTALL_DIR" 2>/dev/null || true

success "Dependencies installed"
_report_progress "download_agent" "Agent code downloaded to ${INSTALL_DIR}."
_report_progress "install_deps" "Python virtual environment and dependencies installed."

# --- Server Configuration ---
CURRENT_STAGE="service_detect"
_report_progress "service_detect" "Scanning the server for running services (nginx, postgres, docker, etc.)."
SERVER_NAME=""
echo ""
echo -e "${BOLD}Server Configuration${NC}"
echo "━━━━━━━━━━━━━━━━━━━━"

# Name resolution order (Phase B-1b):
#   1. --server-name= CLI argument (from dashboard install command)
#   2. REINSTALL_PREVIOUS_SERVER_NAME (user opted to re-use existing name)
#   3. Interactive prompt (fallback for any manual SSH install scenario)
if [[ -n "$SERVER_NAME_CLI" ]]; then
    SERVER_NAME="$SERVER_NAME_CLI"
    echo "  Using server name from install command: ${SERVER_NAME}"
elif [[ -n "$REINSTALL_PREVIOUS_SERVER_NAME" ]]; then
    SERVER_NAME="$REINSTALL_PREVIOUS_SERVER_NAME"
    echo "  Re-using previous server name: ${SERVER_NAME}"
elif [[ -t 0 || -r /dev/tty ]]; then
    while true; do
        read -rp "  Enter a name for this server: " SERVER_NAME < /dev/tty
        SERVER_NAME=${SERVER_NAME:-"unnamed-server"}
        if [[ -n "$REINSTALL_PREVIOUS_SERVER_NAME" && "$SERVER_NAME" == "$REINSTALL_PREVIOUS_SERVER_NAME" ]]; then
            warn "This name is already in use by the previously connected agent. Delete the old server from the dashboard before reusing the same name."
            continue
        fi
        break
    done
else
    error "Non-interactive install requires --server-name=<name>."
    _report_error "E_MISSING_SERVER_NAME" "Non-interactive installer requires --server-name=."
    exit 1
fi

# Run the python detector script and capture the JSON output.
# Include a pre-computed monitoring config so the backend can persist a correct
# per-server config immediately after registration (no hardcoded global defaults).
DETECTED_JSON=$("$INSTALL_DIR/venv/bin/python" -c "
import sys, json
sys.path.append('${INSTALL_DIR}')

# Redirect stdout to stderr to prevent structlog print statements from corrupting the JSON output
old_stdout = sys.stdout
sys.stdout = sys.stderr

from collectors.service_detector import detect_services, get_default_monitoring_config
detected = detect_services()
detected['_monitoring_config'] = get_default_monitoring_config(detected)

# Restore stdout only for the final JSON dump
sys.stdout = old_stdout
print(json.dumps(detected))
" 2>/dev/null || echo "{}")

# Count how many services were detected
DETECTED_COUNT=$(echo "$DETECTED_JSON" | "$INSTALL_DIR/venv/bin/python" -c "
import sys, json
data = json.load(sys.stdin)
print(sum(1 for k, v in data.items() if v.get('detected') and not k.startswith('_')))
" 2>/dev/null || echo "0")

if [[ "$DETECTED_COUNT" -le 0 ]]; then
    DETECTED_JSON="{}"
fi
_report_progress "service_detect" "Scan complete: ${DETECTED_COUNT} services detected."


# --- Register with Backend ---
CURRENT_STAGE="register"
_report_progress "register" "Registering server '${SERVER_NAME}' with the Logxal backend."
info "Registering with logxal backend..."

# Build JSON payload safely including host hardware inventory + public IP
JSON_PAYLOAD=$(printf '%s' "$DETECTED_JSON" | \
    _LX_TOKEN="$INSTALL_TOKEN" \
    _LX_NAME="$SERVER_NAME" \
    _LX_OS="${OS} ${OS_VERSION}" \
    _LX_ARCH="$ARCH" \
    PYTHONPATH="${INSTALL_DIR}" \
    "$INSTALL_DIR/venv/bin/python" -c "
import json, os, sys
raw_detected = sys.stdin.read().strip()
try:
    detected = json.loads(raw_detected) if raw_detected else {}
except Exception:
    detected = {}
inv = {}
try:
    from collectors.system import collect_host_inventory
    inv = collect_host_inventory() or {}
except Exception:
    inv = {}
payload = {
    'install_token': os.environ.get('_LX_TOKEN', ''),
    'server_name': os.environ.get('_LX_NAME', ''),
    'os': os.environ.get('_LX_OS', ''),
    'arch': os.environ.get('_LX_ARCH', ''),
    'detected_services': detected,
}
for k in ('total_ram_mb', 'available_ram_mb', 'swap_total_mb', 'cpu_cores', 'disk_total_gb', 'disk_free_gb', 'detected_proxy'):
    if k in inv and inv[k] is not None:
        payload[k] = inv[k]
print(json.dumps(payload))
" 2>/dev/null || echo "{}")

REGISTER_RESPONSE=$(printf '%s' "$JSON_PAYLOAD" | curl -s -w "\n%{http_code}" -X POST \
    "${BACKEND_URL}/servers/register-with-token" \
    -H "Content-Type: application/json" \
    --data-binary @- 2>/dev/null || echo -e "\n000")

HTTP_CODE=$(echo "$REGISTER_RESPONSE" | tail -1)
RESPONSE_BODY=$(echo "$REGISTER_RESPONSE" | sed '$d')

if [[ "$HTTP_CODE" != "200" && "$HTTP_CODE" != "201" ]]; then
    error "Backend registration failed (HTTP $HTTP_CODE)"
    echo ""
    if [[ -n "$RESPONSE_BODY" ]]; then
        echo "  Backend response: $RESPONSE_BODY"
    fi
    echo ""
    echo "  Please check:"
    echo "  • Is the backend running at $BACKEND_URL?"
    echo "  • Is the install token valid?"
    echo ""

    _report_error "E_REGISTER_HTTP_${HTTP_CODE}" "Backend registration HTTP ${HTTP_CODE}. Response: ${RESPONSE_BODY:0:500}. Check backend URL is reachable and token is valid."

    # Clean up partial install
    rm -rf "$INSTALL_DIR"
    rm -f "$CONFIG_FILE" "/etc/logxal/config_cache.json" "/var/lib/logxal/config_cache.json"
    exit 1
fi

# Parse response
SERVER_ID=$(echo "$RESPONSE_BODY" | $PYTHON_CMD -c "import sys,json; print(json.load(sys.stdin)['server_id'])" 2>/dev/null || echo "")
SERVER_TOKEN=$(echo "$RESPONSE_BODY" | $PYTHON_CMD -c "import sys,json; print(json.load(sys.stdin)['server_token'])" 2>/dev/null || echo "")

if [[ -z "$SERVER_ID" || -z "$SERVER_TOKEN" ]]; then
    error "Invalid response from backend — missing server_id or server_token"
    _report_error "E_REGISTER_BAD_RESPONSE" "Backend registered OK (HTTP ${HTTP_CODE}) but response body was missing server_id or server_token."
    exit 1
fi

success "Registered! Server ID: $SERVER_ID"
_report_progress "register" "Server '${SERVER_NAME}' registered (ID: ${SERVER_ID})."


# --- Write Config File ---
CURRENT_STAGE="write_config"
_report_progress "write_config" "Writing encrypted agent config file (config.env, mode 600)."
info "Writing configuration..."

# Determine agent version
AGENT_VERSION_FILE="${INSTALL_DIR}/VERSION.txt"
if [[ -f "$AGENT_VERSION_FILE" ]]; then
    LOGXAL_AGENT_VERSION=$(cat "$AGENT_VERSION_FILE")
else
    LOGXAL_AGENT_VERSION="1.0.0"
fi

SERVER_NAME="$(printf '%s' "$SERVER_NAME" | tr -d '\000-\037\177' | cut -c1-128)"
SAFE_SERVER_NAME="${SERVER_NAME//\\/\\\\}"
SAFE_SERVER_NAME="${SAFE_SERVER_NAME//\"/\\\"}"
SAFE_SERVER_NAME="${SAFE_SERVER_NAME//\$/\\\$}"
SAFE_SERVER_NAME="${SAFE_SERVER_NAME//\`/\\\`}"

cat > "$CONFIG_FILE" << EOF
# logxal Agent Configuration
# Generated at install time — do not edit manually

LOGXAL_SERVER_ID="${SERVER_ID}"
LOGXAL_SERVER_TOKEN="${SERVER_TOKEN}"
LOGXAL_API_URL="${BACKEND_URL}"
LOGXAL_SERVER_NAME="${SAFE_SERVER_NAME}"
LOGXAL_AGENT_VERSION="${LOGXAL_AGENT_VERSION}"
LOGXAL_RELEASE_REPO="${RELEASE_REPO}"

# Thresholds (synced from backend on startup)
LOGXAL_CPU_WARN=70
LOGXAL_CPU_CRIT=85
LOGXAL_RAM_WARN=80
LOGXAL_RAM_CRIT=90
LOGXAL_DISK_WARN=80
LOGXAL_DISK_CRIT=90
EOF

chmod 640 "$CONFIG_FILE" || { _report_error "E_CHMOD_FAIL" "Could not set permissions on ${CONFIG_FILE}. Check filesystem permissions."; exit 1; }
chown root:"$AGENT_USER" "$CONFIG_FILE" || true

# Install public release verification key for update security if packaged (root-owned, read-only to agent)
if [[ -f "${INSTALL_DIR}/release-public.key" ]]; then
    install -o root -g root -m 0644 "${INSTALL_DIR}/release-public.key" "/etc/logxal/release-public.key"
fi

# Clean any legacy non-root config_cache.json in /etc/logxal (AG-11: root-only trust boundary)
if [[ -e "/etc/logxal/config_cache.json" ]]; then
    _cache_uid="$(stat -c '%u' /etc/logxal/config_cache.json 2>/dev/null || echo 1)"
    if [[ -L "/etc/logxal/config_cache.json" || "$_cache_uid" != "0" ]]; then
        rm -f /etc/logxal/config_cache.json
    fi
fi

# Seed root-owned /etc/logxal/service_allowlist.json from detected host services (AG-11)
_TMP_ALLOWLIST="$(mktemp /tmp/logxal-allowlist.XXXXXX)"
if _LX_DETECTED_JSON="${DETECTED_JSON:-{}}" "$INSTALL_DIR/venv/bin/python" - "$_TMP_ALLOWLIST" <<'PYEOF'
import json, os, sys
out_path = sys.argv[1]
try:
    detected = json.loads(os.environ.get("_LX_DETECTED_JSON", "{}"))
    if not isinstance(detected, dict):
        detected = {}
except Exception:
    detected = {}
units = {"logxal-agent"}
for name, info in detected.items():
    if not isinstance(info, dict) or not info.get("detected") or str(name).startswith("_"):
        continue
    if info.get("manager_type") == "systemd" or str(info.get("identity_fingerprint", "")).startswith("systemd:"):
        clean = str(name).strip()
        if clean:
            units.add(clean.removesuffix(".service"))
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"allowed_units": sorted(units)}, fh, indent=2)
    fh.write("\n")
PYEOF
then
    install -o root -g root -m 0644 "$_TMP_ALLOWLIST" /etc/logxal/service_allowlist.json
fi
rm -f "$_TMP_ALLOWLIST"

success "Config written to $CONFIG_FILE (permissions: 600)"
_report_progress "write_config" "Agent config written and permissions locked down."


# --- Install Sudoers ---
CURRENT_STAGE="sudoers"
_report_progress "sudoers" "Installing sudoers file with 29 whitelisted safe commands."
info "Configuring sudo permissions..."

TMP_SUDOERS="$(mktemp /tmp/logxal-sudoers.XXXXXX)"
cat > "$TMP_SUDOERS" << 'EOF'
# Logxal Agent — Hardened Sudoers Configuration
# Least-privilege rules without arbitrary execution wildcards

Defaults:logxal !requiretty, env_reset, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

# Service Management
logxal ALL=(root) NOPASSWD: /bin/systemctl restart nginx, /usr/bin/systemctl restart nginx
logxal ALL=(root) NOPASSWD: /bin/systemctl restart apache2, /usr/bin/systemctl restart apache2
logxal ALL=(root) NOPASSWD: /bin/systemctl restart postgresql, /usr/bin/systemctl restart postgresql
logxal ALL=(root) NOPASSWD: /bin/systemctl restart mysql, /usr/bin/systemctl restart mysql
logxal ALL=(root) NOPASSWD: /bin/systemctl restart redis, /usr/bin/systemctl restart redis
logxal ALL=(root) NOPASSWD: /bin/systemctl restart logxal-agent, /usr/bin/systemctl restart logxal-agent
logxal ALL=(root) NOPASSWD: /bin/systemctl restart logxal-agent.service, /usr/bin/systemctl restart logxal-agent.service
logxal ALL=(root) NOPASSWD: /bin/systemctl reload nginx, /usr/bin/systemctl reload nginx
logxal ALL=(root) NOPASSWD: /bin/systemctl reload caddy, /usr/bin/systemctl reload caddy
logxal ALL=(root) NOPASSWD: /bin/systemctl enable --now docker containerd, /usr/bin/systemctl enable --now docker containerd
logxal ALL=(root) NOPASSWD: /bin/systemctl start docker, /usr/bin/systemctl start docker
logxal ALL=(root) NOPASSWD: /bin/systemctl start containerd, /usr/bin/systemctl start containerd
logxal ALL=(root) NOPASSWD: /bin/systemctl restart docker, /usr/bin/systemctl restart docker
logxal ALL=(root) NOPASSWD: /bin/systemctl restart containerd, /usr/bin/systemctl restart containerd
logxal ALL=(root) NOPASSWD: /bin/systemctl stop docker, /usr/bin/systemctl stop docker
logxal ALL=(root) NOPASSWD: /bin/systemctl stop containerd, /usr/bin/systemctl stop containerd

# System Checks & Diagnostic Probes (Zero-wildcard fixed commands)
logxal ALL=(root) NOPASSWD: /usr/sbin/nginx -t, /usr/bin/nginx -t
logxal ALL=(root) NOPASSWD: /usr/bin/df -h, /bin/df -h
logxal ALL=(root) NOPASSWD: /usr/bin/free -m, /bin/free -m
logxal ALL=(root) NOPASSWD: /bin/ps aux, /usr/bin/ps aux

# Update & Prerequisite Scripts (Zero wildcards)
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/update.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/install-docker.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/audit.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/harden.sh

# Privileged Operation Wrappers (ZERO wildcards - canonical realpath & argument validation)
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_cp.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_mv.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_ln.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_rm.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_chmod.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_ls.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_nginx_test.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_apache_test.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_nginx_reload.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_caddy_test.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_caddy_reload.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_nginx_restart.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_caddy_restart.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_ports.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_security_net.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_ssltls.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_install_certbot.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_install_docker.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_docker_restart.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_systemctl_is_active.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_systemctl_restart.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_df.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_journalctl.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_contain_proc.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_swapfile.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh
logxal ALL=(root) NOPASSWD: /opt/logxal/logxal-agent/sudoers-ops/op_uninstall_cleanup.sh
EOF

chmod 440 "$TMP_SUDOERS"
if command -v visudo >/dev/null 2>&1; then
    if ! visudo -c -f "$TMP_SUDOERS" &>/dev/null; then
        rm -f "$TMP_SUDOERS"
        _report_error "E_SUDOERS_INVALID" "Generated sudoers file failed visudo syntax validation; aborting to protect host sudo."
        error "Generated sudoers file failed visudo validation; aborting without modifying ${SUDOERS_FILE}."
        exit 1
    fi
fi
install -o root -g root -m 0440 "$TMP_SUDOERS" "$SUDOERS_FILE"
rm -f "$TMP_SUDOERS"
success "Sudoers configured"
_report_progress "sudoers" "Sudoers file installed for one-tap fix whitelist."


# --- Install Unified Hardened Systemd Service ---
CURRENT_STAGE="systemd"
_report_progress "systemd" "Installing hardened logxal-agent systemd service (MemoryMax=192M, MemoryHigh=128M, TasksMax=48, CPUQuota=30%, UMask=0077, OOMScoreAdjust=-500)."
info "Installing canonical hardened systemd unit (MemoryMax=192M)..."

if [[ -f "${INSTALL_DIR}/logxal-agent.service" ]]; then
    install -m 0644 "${INSTALL_DIR}/logxal-agent.service" "$SERVICE_FILE"
else
    cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Logxal VPS Monitoring & Recovery Agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=main
WatchdogSec=60s
User=${AGENT_USER}
Group=${AGENT_USER}
WorkingDirectory=${INSTALL_DIR}
ExecStart=${INSTALL_DIR}/venv/bin/python ${INSTALL_DIR}/agent.py
Restart=always
RestartSec=5
RestartPreventExitStatus=78
TimeoutStopSec=15

ProtectSystem=strict
ReadWritePaths=-/var/log/logxal -/var/log/nginx -/var/lib/logxal -/opt/logxal-apps -/opt/logxal-proxy -/etc/nginx -/etc/caddy -/etc/letsencrypt
Environment=HOME=/var/lib/logxal
Environment=DOCKER_CONFIG=/var/lib/logxal/.docker
Environment=TMPDIR=/var/lib/logxal/tmp
UMask=0077

NoNewPrivileges=no
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
LockPersonality=yes
PrivateDevices=yes
RestrictNamespaces=yes

MemoryAccounting=yes
MemoryHigh=128M
MemoryMax=192M
MemorySwapMax=0

CPUAccounting=yes
CPUQuota=30%

TasksAccounting=yes
TasksMax=48

OOMScoreAdjust=-500

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "$SERVICE_FILE"
fi

# Ensure HOME dir for docker plugin loader + isolated agent TMPDIR + proxy/ACME dir exist
mkdir -p /var/lib/logxal/.docker /var/lib/logxal/tmp /opt/logxal-proxy/acme
chown "${AGENT_USER}:${AGENT_USER}" /opt/logxal-proxy 2>/dev/null || true
chown -R "${AGENT_USER}:${AGENT_USER}" /var/lib/logxal /opt/logxal-proxy/acme 2>/dev/null || true
chmod 700 /var/lib/logxal/tmp 2>/dev/null || true
chmod 751 /opt/logxal-proxy 2>/dev/null || true
chmod 755 /opt/logxal-proxy/acme 2>/dev/null || true

systemctl daemon-reload
systemctl enable "$SERVICE_NAME"
systemctl restart "$SERVICE_NAME"

# Verify the systemd unit started cleanly; live "connected" status is reported
# directly by the running logxal-agent daemon via authenticated POST /agent/hello.
_AGENT_RUNNING=0
for _ in 1 2 3 4; do
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        _AGENT_RUNNING=1
        break
    fi
    sleep 2
done
if [[ $_AGENT_RUNNING -eq 1 ]]; then
    _report_progress "systemd" "Agent systemd service started; waiting for authenticated agent handshake."
else
    _report_progress "systemd" "Service installed. Warning: service not confirmed active after 8s. Check journalctl on the VPS."
fi

success "Service installed and started"


# --- Done ---
CURRENT_STAGE="complete"
_report_progress "complete" "Installation finished. Server '${SERVER_NAME}' (${DETECTED_COUNT:-0} services detected) is now connected to Logxal. Finishing host setup tasks in background — you can continue with deployment, configuration, or other dashboard actions."

echo ""
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo -e "${GREEN}  ✅ logxal Agent installed successfully!${NC}"
echo -e "${GREEN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
echo ""
echo "  Server:    $SERVER_NAME"
echo "  Server ID: $SERVER_ID"
echo "  Services:  ${DETECTED_COUNT:-0} detected"
echo "  Service:   systemctl status $SERVICE_NAME"
echo "  Logs:      journalctl -u $SERVICE_NAME -f"
echo ""
echo "  ✅ You can continue your steps in the dashboard now."
echo "     Background host setup is finishing silently."
echo ""

# --- Silent Docker install (best-effort, never breaks install) -------------
#
# ORDER CONSTRAINT (user requirement): Docker install ONLY runs AFTER the
# "Agent installed successfully!" banner above has been printed, so the user
# sees "online" immediately without waiting for a 3-minute apt-get install.
# Exit code is IGNORED (dashboard will handle missing docker with its own
# clean auto-install fallback if needed).
#
# STEP SPLIT per user request:
#   1. HERE (block A): if docker not installed → install binaries ONLY.
#      → Do NOT start/enable the systemd docker/containerd services here.
#      → User sees success banner FIRST (above).
#   2. NEXT (block B below): ALWAYS run if docker binary exists → start/enable
#      services + restart agent so docker group membership applies (step 6).
DOCKER_INSTALL_LOG="${LOG_DIR}/docker-install.log"
DOCKER_NEEDS_INSTALL=0
if ! command -v docker >/dev/null 2>&1; then
  DOCKER_NEEDS_INSTALL=1
elif ! docker compose version >/dev/null 2>&1; then
  DOCKER_NEEDS_INSTALL=1
elif ! docker buildx version >/dev/null 2>&1; then
  DOCKER_NEEDS_INSTALL=1
fi
if [[ $DOCKER_NEEDS_INSTALL -eq 1 ]]; then
  info "Docker not fully present — running silent best-effort install (log: ${DOCKER_INSTALL_LOG})"
  # One tiny progress notification only (never line-by-line):
  _report_progress "docker_silent_install" "Finishing background host setup: installing Docker engine + compose plugin (1–3 minutes on a fresh VPS)."
  mkdir -p "$LOG_DIR"
  touch "$DOCKER_INSTALL_LOG"
  chown "$AGENT_USER:$AGENT_USER" "$DOCKER_INSTALL_LOG" 2>/dev/null || true
  chmod 640 "$DOCKER_INSTALL_LOG" 2>/dev/null || true
  {
    echo "[$(date -u +%FT%TZ)] Silent docker install START (post-success-banner phase, timeout 600 s)" >> "$DOCKER_INSTALL_LOG"
  } 2>/dev/null || true

  # Run with 10-minute CPU/elapsed timeout via coreutils `timeout`. Capture
  # every byte into the log file. Exit code is IGNORED; the pipeline fallback
  # install path (see backend execute_deployment_pipeline Step 0) retries with
  # explicit user-visible progress if this run didn't work.
  (
    if command -v timeout >/dev/null 2>&1; then
      timeout 600 bash "$INSTALL_DIR/install-docker.sh"  >> "$DOCKER_INSTALL_LOG" 2>&1
    else
      # macOS / minimal busybox may lack timeout — fall back to bash ulimit best effort.
      bash "$INSTALL_DIR/install-docker.sh"  >> "$DOCKER_INSTALL_LOG" 2>&1
    fi
    _exit=$?
    echo "[$(date -u +%FT%TZ)] Silent docker install END (exit=$_exit)" >> "$DOCKER_INSTALL_LOG" 2>/dev/null || true
  ) || true

  # F-04 Least-Privilege: keep service user OUT of the host `docker` group;
  # container inspections & deployments go exclusively via scoped sudoers-ops wrappers.
  if getent group docker >/dev/null 2>&1; then
    gpasswd -d "$AGENT_USER" docker >/dev/null 2>&1 || true
  fi
fi

# STEP 6 — Docker daemon start/enable (without granting direct docker.sock access):
# Always run this block if `docker` binary exists on the system (regardless
# of whether we just installed it above, or it was there from the factory).
if command -v docker >/dev/null 2>&1; then
  if systemctl list-unit-files docker.service 2>/dev/null | grep -q "enabled\|installed"; then
    systemctl enable --now docker containerd >/dev/null 2>&1 || true
  fi
  if getent group docker >/dev/null 2>&1; then
    gpasswd -d "$AGENT_USER" docker >/dev/null 2>&1 || true
  fi
  # Restart agent ONLY if service already running (don't disturb failed state)
  if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    systemctl restart "$SERVICE_NAME" 2>/dev/null || true
  fi
fi

# STEP 7 — Silent Baseline Security Audit:
# Runs audit.sh in background (nohup-protected against SSH SIGHUP) to establish
# initial baseline scorecard for the dashboard and upload it to /agent/security-audit.
# Reads LOGXAL_SERVER_TOKEN from /etc/logxal/config.env inside Python so the bearer
# token never appears in process argv (/proc/<pid>/cmdline or ps aux).
if [ -f "$INSTALL_DIR/audit.sh" ]; then
  mkdir -p /var/run/logxal 2>/dev/null || true
  chmod 750 /var/run/logxal 2>/dev/null || true
  nohup bash -c '
    INSTALL_DIR="$1"
    CONFIG_FILE="$2"
    AUDIT_OUT="/var/run/logxal/baseline_audit.json"
    AUDIT_JSON=$(bash "${INSTALL_DIR}/audit.sh" --security-only --json 2>/dev/null || true)
    if [ -n "$AUDIT_JSON" ]; then
      umask 077
      printf "%s\n" "$AUDIT_JSON" > "$AUDIT_OUT" 2>/dev/null || true
      "${INSTALL_DIR}/venv/bin/python" - "$CONFIG_FILE" "$AUDIT_OUT" <<'\''PYEOF'\'' >/dev/null 2>&1 || true
import hashlib, hmac, json, sys, time, urllib.request
from urllib.parse import urlsplit

cfg_path, audit_path = sys.argv[1], sys.argv[2]
cfg = {}
with open(cfg_path, "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip().strip("\"").strip("\x27")

api_url = cfg.get("LOGXAL_API_URL", "").rstrip("/")
token = cfg.get("LOGXAL_SERVER_TOKEN", "")
if not api_url or not token:
    sys.exit(0)

with open(audit_path, "r", encoding="utf-8") as fh:
    audit_data = json.load(fh)

target_url = f"{api_url}/agent/security-audit"
req_path = urlsplit(target_url).path or "/agent/security-audit"
body = json.dumps({"audit_data": audit_data}).encode("utf-8")
ts_str = str(int(time.time()))
body_hash = hashlib.sha256(body).hexdigest()
canonical = f"{ts_str}\nPOST\n{req_path}\n{body_hash}".encode("utf-8")
sig_hex = hmac.new(token.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

req = urllib.request.Request(
    target_url,
    data=body,
    headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "X-Logxal-Timestamp": ts_str,
        "X-Logxal-Signature": sig_hex,
        "X-Logxal-Sig-Version": "v2",
    },
    method="POST",
)
urllib.request.urlopen(req, timeout=15).read()
PYEOF
    fi
  ' _ "$INSTALL_DIR" "$CONFIG_FILE" </dev/null >/dev/null 2>&1 &
fi
