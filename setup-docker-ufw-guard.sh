#!/usr/bin/env bash
# =============================================================================
# Logxal — Docker + UFW Bypass Guard (LIVE-05)
# =============================================================================
# Docker manages PREROUTING DNAT rules in iptables before UFW's INPUT chain,
# meaning `-p 8080:80` (0.0.0.0:8080) bypasses UFW completely on co-hosted VPSes.
#
# Modes:
#   --check   Inspect running Docker containers for public 0.0.0.0/:: port binds
#             and verify whether UFW `DOCKER-USER` guard is installed. Pass
#             `--strict` to exit 1 when exposed bindings lack a guard.
#   --apply   Install an idempotent `DOCKER-USER` filter block into
#             /etc/ufw/after.rules and reload UFW cleanly (preserving bridge &
#             loopback traffic and established connections).
#
# Optional: DOCKER_USER_ALLOW_TCP_PORTS="80,443" allows specified container ports.
# =============================================================================
set -euo pipefail

MODE="check"
STRICT=0
UFW_AFTER_RULES="${UFW_AFTER_RULES:-/etc/ufw/after.rules}"
BEGIN_MARKER="# BEGIN LOGXAL DOCKER-USER UFW GUARD"
END_MARKER="# END LOGXAL DOCKER-USER UFW GUARD"

for arg in "$@"; do
    case "$arg" in
        --check) MODE="check" ;;
        --apply) MODE="apply" ;;
        --strict) STRICT=1 ;;
        -h|--help)
            echo "Usage: $0 [--check] [--strict] [--apply]"
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

_report_exposed_ports() {
    if ! command -v docker >/dev/null 2>&1; then
        return 0
    fi
    local exposed
    exposed="$(docker ps --format '{{.Names}}\t{{.Ports}}' 2>/dev/null | grep -E '(0\.0\.0\.0:|\[::\]:|:::)' || true)"
    if [[ -n "$exposed" ]]; then
        echo "WARN: Running Docker containers with non-loopback port bindings (prefer 127.0.0.1:<host>:<container>):" >&2
        while IFS= read -r line; do
            echo "  - $line" >&2
        done <<< "$exposed"
        return 1
    fi
    return 0
}

_has_guard_block() {
    [[ -f "$UFW_AFTER_RULES" ]] && grep -Fq "$BEGIN_MARKER" "$UFW_AFTER_RULES"
}

if [[ "$MODE" == "check" ]]; then
    if ! command -v docker >/dev/null 2>&1; then
        echo "OK: Docker not installed on host; no DOCKER-USER UFW bypass risk."
        exit 0
    fi

    UNBOUND_WARN=0
    if ! _report_exposed_ports; then
        UNBOUND_WARN=1
    fi

    GUARD_PRESENT=0
    if _has_guard_block; then
        GUARD_PRESENT=1
    elif command -v iptables >/dev/null 2>&1 && iptables -S DOCKER-USER 2>/dev/null | grep -qE -- '-j DROP\b'; then
        GUARD_PRESENT=1
    fi

    if [[ "$GUARD_PRESENT" -eq 1 ]]; then
        echo "OK: DOCKER-USER UFW guard is configured."
        exit 0
    fi

    if [[ "$UNBOUND_WARN" -eq 1 ]]; then
        echo "WARN: Docker containers expose public ports without a DOCKER-USER guard in $UFW_AFTER_RULES." >&2
        echo "      Rebind containers to 127.0.0.1:<port>:<port> or run: sudo bash $0 --apply" >&2
        if [[ "$STRICT" -eq 1 ]]; then
            exit 1
        fi
    else
        echo "INFO: Docker is installed; no 0.0.0.0 container ports active. Run 'sudo bash $0 --apply' to harden DOCKER-USER preemptively."
    fi
    exit 0
fi

# --apply mode
if [[ "$(id -u)" -ne 0 ]]; then
    echo "ERROR: --apply must be run as root." >&2
    exit 1
fi

if [[ ! -f "$UFW_AFTER_RULES" ]]; then
    echo "ERROR: $UFW_AFTER_RULES not found; is UFW installed?" >&2
    exit 1
fi

ALLOW_RULES=""
_effective_ports="${DOCKER_USER_ALLOW_TCP_PORTS:-}"
if [[ -z "$_effective_ports" ]] && command -v docker >/dev/null 2>&1; then
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -qx 'logxal-caddy'; then
        _effective_ports="80,443"
    fi
fi
if [[ -n "$_effective_ports" ]]; then
    IFS=',' read -ra _ports <<< "$_effective_ports"
    for p in "${_ports[@]}"; do
        p="${p//[[:space:]]/}"
        if [[ "$p" =~ ^[0-9]{1,5}$ ]] && (( p >= 1 && p <= 65535 )); then
            ALLOW_RULES="${ALLOW_RULES}-A DOCKER-USER -p tcp -m conntrack --ctorigdstport ${p} -j RETURN"$'\n'
        else
            echo "ERROR: Invalid port in DOCKER_USER_ALLOW_TCP_PORTS: '$p'" >&2
            exit 1
        fi
    done
fi

UFW_AFTER6_RULES="${UFW_AFTER6_RULES:-/etc/ufw/after6.rules}"
TMP_DIR="$(mktemp -d /tmp/logxal-docker-ufw.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT
cp -p "$UFW_AFTER_RULES" "$TMP_DIR/after.rules.bak"
if [[ -f "$UFW_AFTER6_RULES" ]]; then
    cp -p "$UFW_AFTER6_RULES" "$TMP_DIR/after6.rules.bak"
fi

python3 - "$UFW_AFTER_RULES" "$TMP_DIR/after.rules.new" "$BEGIN_MARKER" "$END_MARKER" "$ALLOW_RULES" "v4" <<'PYEOF'
import sys

src_path, dst_path, begin_m, end_m, allow_rules, fam = sys.argv[1:7]
text = open(src_path, encoding="utf-8").read()

lines = text.splitlines(keepends=True)
cleaned = []
inside = False
for line in lines:
    if begin_m in line:
        inside = True
        continue
    if inside:
        if end_m in line:
            inside = False
        continue
    cleaned.append(line)

if fam == "v6":
    private_nets = (
        "-A DOCKER-USER -s fc00::/7 -j RETURN\n"
        "-A DOCKER-USER -s fe80::/10 -j RETURN\n"
    )
else:
    private_nets = (
        "-A DOCKER-USER -s 10.0.0.0/8 -j RETURN\n"
        "-A DOCKER-USER -s 172.16.0.0/12 -j RETURN\n"
        "-A DOCKER-USER -s 192.168.0.0/16 -j RETURN\n"
    )

guard_block = (
    f"\n{begin_m}\n"
    "*filter\n"
    ":DOCKER-USER - [0:0]\n"
    "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
    "-A DOCKER-USER -i lo -j RETURN\n"
    "-A DOCKER-USER -i docker0 -j RETURN\n"
    "-A DOCKER-USER -i br-+ -j RETURN\n"
    f"{private_nets}"
    f"{allow_rules}"
    "-A DOCKER-USER -j DROP\n"
    "COMMIT\n"
    f"{end_m}\n"
)

out = "".join(cleaned).rstrip("\n") + "\n" + guard_block
with open(dst_path, "w", encoding="utf-8") as f:
    f.write(out)
PYEOF

install -o root -g root -m 0640 "$TMP_DIR/after.rules.new" "$UFW_AFTER_RULES"

if [[ -f "$UFW_AFTER6_RULES" ]]; then
    python3 - "$UFW_AFTER6_RULES" "$TMP_DIR/after6.rules.new" "$BEGIN_MARKER" "$END_MARKER" "$ALLOW_RULES" "v6" <<'PYEOF'
import sys

src_path, dst_path, begin_m, end_m, allow_rules, fam = sys.argv[1:7]
text = open(src_path, encoding="utf-8").read()

lines = text.splitlines(keepends=True)
cleaned = []
inside = False
for line in lines:
    if begin_m in line:
        inside = True
        continue
    if inside:
        if end_m in line:
            inside = False
        continue
    cleaned.append(line)

guard_block = (
    f"\n{begin_m}\n"
    "*filter\n"
    ":DOCKER-USER - [0:0]\n"
    "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN\n"
    "-A DOCKER-USER -i lo -j RETURN\n"
    "-A DOCKER-USER -i docker0 -j RETURN\n"
    "-A DOCKER-USER -i br-+ -j RETURN\n"
    "-A DOCKER-USER -s fc00::/7 -j RETURN\n"
    "-A DOCKER-USER -s fe80::/10 -j RETURN\n"
    f"{allow_rules}"
    "-A DOCKER-USER -j DROP\n"
    "COMMIT\n"
    f"{end_m}\n"
)

out = "".join(cleaned).rstrip("\n") + "\n" + guard_block
with open(dst_path, "w", encoding="utf-8") as f:
    f.write(out)
PYEOF
    install -o root -g root -m 0640 "$TMP_DIR/after6.rules.new" "$UFW_AFTER6_RULES"
fi

if command -v ufw >/dev/null 2>&1; then
    if ! ufw reload >/dev/null 2>&1; then
        echo "ERROR: ufw reload failed; restoring $UFW_AFTER_RULES." >&2
        cp -p "$TMP_DIR/after.rules.bak" "$UFW_AFTER_RULES"
        if [[ -f "$TMP_DIR/after6.rules.bak" ]]; then
            cp -p "$TMP_DIR/after6.rules.bak" "$UFW_AFTER6_RULES"
        fi
        exit 1
    fi
fi

_report_exposed_ports || true
echo "Applied DOCKER-USER UFW guard to $UFW_AFTER_RULES."
