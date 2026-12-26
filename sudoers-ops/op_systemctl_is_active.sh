#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: systemctl is-active
# Confinement: Strict systemd unit name regex validation
# ==============================================================================
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Error: Usage: op_systemctl_is_active.sh <unit_name>" >&2
    exit 1
fi

UNIT="$1"
if [[ ${#UNIT} -gt 64 || ! "$UNIT" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$ ]]; then
    echo "Error: Invalid unit name format: $UNIT" >&2
    exit 1
fi

exec /bin/systemctl is-active "$UNIT"
