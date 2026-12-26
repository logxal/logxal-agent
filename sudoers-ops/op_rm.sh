#!/usr/bin/env bash
# Zero-wildcard sudoers wrapper for /bin/rm
# Strictly confined to managed paths via TOCTOU-free dir_fd execution in _safe_fs.py.
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "Error: op_rm requires at least one target path" >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="/usr/bin/python3"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="$(command -v python3)"
fi

exec "$PY_BIN" "${SCRIPT_DIR}/_safe_fs.py" rm "$@"
