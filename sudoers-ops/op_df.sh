#!/usr/bin/env bash
# Logxal Sudoers Operation: df (zero-wildcard disk probe)
set -euo pipefail
TARGET="${1:-/}"
if [[ "$TARGET" != /* || "$TARGET" == *".."* ]]; then
    echo "Error: Invalid df target path: $TARGET" >&2
    exit 1
fi
case "$TARGET" in
    /|/var|/var/log|/opt/logxal-apps|/opt/logxal-apps/*)
        ;;
    *)
        echo "Error: df target path not permitted: $TARGET" >&2
        exit 1
        ;;
esac
DF_BIN=""
if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_DF_BIN:-}" && -x "${LOGXAL_TEST_DF_BIN}" ]]; then
    DF_BIN="$LOGXAL_TEST_DF_BIN"
else
    for _cand in /usr/bin/df /bin/df; do
        if [[ -x "$_cand" ]]; then
            DF_BIN="$_cand"
            break
        fi
    done
fi
if [[ -z "$DF_BIN" ]]; then
    echo "Error: df binary not found" >&2
    exit 1
fi
exec "$DF_BIN" -PB1 -- "$TARGET"
