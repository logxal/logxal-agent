#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Confined Read-Only Socket-to-PID Visibility (`AG-09`)
# Security invariant: zero arguments, runs `ss -tunap -H` read-only and outputs
# strictly sanitized `proto|state|laddr|raddr|pid|comm` lines (capped at 2000).
# ==============================================================================
set -euo pipefail

if [[ $# -ne 0 ]]; then
    echo "Error: op_security_net.sh accepts no arguments" >&2
    exit 1
fi

SS_BIN=""
for cand in /usr/bin/ss /bin/ss; do
    if [[ -x "$cand" ]]; then
        SS_BIN="$cand"
        break
    fi
done
if [[ -z "$SS_BIN" ]]; then
    SS_BIN="$(command -v ss || true)"
fi
if [[ -z "$SS_BIN" || ! -x "$SS_BIN" ]]; then
    echo "Error: ss binary not found" >&2
    exit 1
fi

"$SS_BIN" -tunap -H 2>/dev/null | awk '
NR > 2000 { exit }
NF >= 6 {
    proto = $1
    state = $2
    laddr = $5
    raddr = $6
    pid = ""
    comm = ""
    rest = ""
    for (i = 7; i <= NF; i++) {
        rest = rest " " $i
    }
    if (match(rest, /"[^"]+",pid=[0-9]+/)) {
        seg = substr(rest, RSTART, RLENGTH)
        sub(/^"/, "", seg)
        split(seg, parts, "\",pid=")
        comm = parts[1]
        pid = parts[2]
        gsub(/[^A-Za-z0-9._:@+-]/, "", comm)
    }
    printf "%s|%s|%s|%s|%s|%s\n", proto, state, laddr, raddr, pid, comm
}'
