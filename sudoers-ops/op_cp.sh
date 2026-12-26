#!/usr/bin/env bash
# Zero-wildcard sudoers wrapper for /bin/cp
# Strictly confined to managed directories via TOCTOU-free dir_fd execution in _safe_fs.py.
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Error: op_cp requires source and destination paths" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="/usr/bin/python3"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="$(command -v python3)"
fi

exec "$PY_BIN" "${SCRIPT_DIR}/_safe_fs.py" cp "$@"
