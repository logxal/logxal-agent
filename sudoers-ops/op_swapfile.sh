#!/usr/bin/env bash
# Logxal Sudoers Operation: swapfile (fixed /swapfile path, bounded 1G/2G/4G size)
set -euo pipefail
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=512M --property=TasksMax=32 \
            --property=TimeoutStartSec=240s --property=TimeoutStopSec=15s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@" </dev/null
    fi
fi

_run_timed() {
    local secs="$1"
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout -k 10 "$secs" "$@" </dev/null
    else
        "$@" </dev/null
    fi
}

SIZE="${1:-2G}"
if [[ "$SIZE" != "1G" && "$SIZE" != "2G" && "$SIZE" != "4G" ]]; then
    echo "Error: Disallowed swap size (allowed: 1G, 2G, 4G): $SIZE" >&2
    exit 1
fi

# Reject container virtualizations where host swapfile allocation fails or is forbidden
if command -v systemd-detect-virt >/dev/null 2>&1; then
    _VIRT="$(systemd-detect-virt --container 2>/dev/null || true)"
    case "$_VIRT" in
        openvz|lxc|lxc-libvirt)
            echo "Error: Swapfile creation is unsupported inside ${_VIRT} containers" >&2
            exit 1
            ;;
    esac
fi

if [[ "$(id -u)" -eq 0 ]]; then
    SWAPFILE="/swapfile"
    FSTAB_FILE="/etc/fstab"
    SWAPON_BIN="/usr/sbin/swapon"
    MKSWAP_BIN="/usr/sbin/mkswap"
    FALLOCATE_BIN="/usr/bin/fallocate"
    DD_BIN="/bin/dd"
    RM_BIN="/bin/rm"
    CHMOD_BIN="/bin/chmod"
else
    SWAPFILE="${LOGXAL_TEST_SWAPFILE:-/swapfile}"
    FSTAB_FILE="${LOGXAL_TEST_FSTAB:-/etc/fstab}"
    SWAPON_BIN="$(command -v swapon || echo /usr/sbin/swapon)"
    MKSWAP_BIN="$(command -v mkswap || echo /usr/sbin/mkswap)"
    FALLOCATE_BIN="$(command -v fallocate || echo /usr/bin/fallocate)"
    DD_BIN="$(command -v dd || echo /bin/dd)"
    RM_BIN="$(command -v rm || echo /bin/rm)"
    CHMOD_BIN="$(command -v chmod || echo /bin/chmod)"
fi

_ensure_fstab_entry() {
    local entry="${SWAPFILE} none swap sw 0 0"
    if [[ ! -f "$FSTAB_FILE" ]]; then
        : > "$FSTAB_FILE"
    fi
    if ! grep -Fq "${SWAPFILE} none swap" "$FSTAB_FILE" 2>/dev/null; then
        printf '%s\n' "$entry" >> "$FSTAB_FILE"
    fi
}

if [[ -e "$SWAPFILE" ]]; then
    if "$SWAPON_BIN" --show 2>/dev/null | grep -Fq "$SWAPFILE"; then
        _ensure_fstab_entry
        echo "Swapfile ${SWAPFILE} already exists"
        exit 0
    fi
    # Clean up stale/partial inactive swapfile left by an aborted run
    "$RM_BIN" -f "$SWAPFILE"
fi

SIZE_MB=$(( ${SIZE%G} * 1024 ))
REQUIRED_MB=$(( SIZE_MB + 1536 ))
SWAP_DIR="$(dirname "$SWAPFILE")"
AVAIL_MB="$(df -Pm "$SWAP_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
if [[ ! "$AVAIL_MB" =~ ^[0-9]+$ ]]; then
    echo "Error: Unable to determine free disk space on ${SWAP_DIR}" >&2
    exit 1
fi
if (( AVAIL_MB < REQUIRED_MB )); then
    echo "Error: Insufficient free disk space on ${SWAP_DIR}: available=${AVAIL_MB}M, required=${REQUIRED_MB}M" >&2
    exit 1
fi

DD_COUNT=$(( SIZE_MB / 4 ))
ROOT_FSTYPE="$(stat -f -c '%T' "$SWAP_DIR" 2>/dev/null || df -T "$SWAP_DIR" 2>/dev/null | tail -n 1 | awk '{print $2}' || echo 'unknown')"

_dd_alloc_swapfile() {
    "$RM_BIN" -f "$SWAPFILE"
    if [[ "$ROOT_FSTYPE" == "btrfs" ]]; then
        : > "$SWAPFILE"
        if command -v chattr >/dev/null 2>&1; then
            if [[ "$SWAPFILE" == "/swapfile" ]]; then
                chattr +C /swapfile 2>/dev/null || true
            else
                chattr +C "$SWAPFILE" 2>/dev/null || true
            fi
        fi
    fi
    if _run_timed 180 "$DD_BIN" if=/dev/zero of="$SWAPFILE" bs=4M count="$DD_COUNT" oflag=direct status=none 2>/dev/null; then
        return 0
    fi
    "$RM_BIN" -f "$SWAPFILE"
    if [[ "$ROOT_FSTYPE" == "btrfs" ]]; then
        : > "$SWAPFILE"
        if command -v chattr >/dev/null 2>&1; then
            if [[ "$SWAPFILE" == "/swapfile" ]]; then
                chattr +C /swapfile 2>/dev/null || true
            else
                chattr +C "$SWAPFILE" 2>/dev/null || true
            fi
        fi
    fi
    _run_timed 180 "$DD_BIN" if=/dev/zero of="$SWAPFILE" bs=4M count="$DD_COUNT" conv=fdatasync status=none
}

USED_DD=false
if [[ "$ROOT_FSTYPE" == "btrfs" ]]; then
    USED_DD=true
    _dd_alloc_swapfile
elif ! _run_timed 30 "$FALLOCATE_BIN" -l "$SIZE" "$SWAPFILE" 2>/dev/null; then
    USED_DD=true
    _dd_alloc_swapfile
fi

"$CHMOD_BIN" 600 "$SWAPFILE"
_run_timed 30 "$MKSWAP_BIN" "$SWAPFILE"
if ! _run_timed 30 "$SWAPON_BIN" "$SWAPFILE" 2>/dev/null; then
    if [[ "$USED_DD" == false ]]; then
        # Sparse/fallocate swapfile fallback: recreate non-sparse with dd once
        _dd_alloc_swapfile
        "$CHMOD_BIN" 600 "$SWAPFILE"
        _run_timed 30 "$MKSWAP_BIN" "$SWAPFILE"
        _run_timed 30 "$SWAPON_BIN" "$SWAPFILE"
        _ensure_fstab_entry
        exit 0
    fi
    "$RM_BIN" -f "$SWAPFILE"
    echo "Error: Failed to activate ${SWAPFILE} with swapon" >&2
    exit 1
fi
_ensure_fstab_entry
exit 0
