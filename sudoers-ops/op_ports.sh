#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: ss -ltnp
# ==============================================================================
set -euo pipefail

if command -v /usr/bin/ss &>/dev/null; then
    exec /usr/bin/ss -ltnp
elif command -v /bin/ss &>/dev/null; then
    exec /bin/ss -ltnp
elif command -v ss &>/dev/null; then
    exec ss -ltnp
else
    echo "Error: ss binary not found" >&2
    exit 1
fi
