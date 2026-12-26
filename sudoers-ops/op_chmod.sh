#!/usr/bin/env bash
# Zero-wildcard sudoers wrapper for /bin/chmod
# Strictly confined to 0600, 0640, 0644, 0750, 0755 inside managed paths via TOCTOU-free _safe_fs.py.
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "Error: Usage: op_chmod.sh <mode> <path>..." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY_BIN="/usr/bin/python3"
if [[ ! -x "$PY_BIN" ]]; then
    PY_BIN="$(command -v python3)"
fi

exec "$PY_BIN" "${SCRIPT_DIR}/_safe_fs.py" chmod "$@"
