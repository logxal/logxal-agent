#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Privileged Agent Revocation / Uninstall Cleanup (AG-12)
# Security invariant: Zero arguments, zero wildcards, never follows symlinks.
# Safely wipes root-owned /etc/logxal/config.env and cached allowlist/config files
# when the server is revoked or uninstalled from the dashboard.
# ==============================================================================
set -euo pipefail
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=128M --property=TasksMax=32 \
            --property=TimeoutStartSec=60s --property=TimeoutStopSec=15s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" "$@" </dev/null
    fi
fi

if [[ $# -ne 0 ]]; then
    echo "Error: op_uninstall_cleanup.sh accepts no arguments" >&2
    exit 1
fi

_wipe_regular_file() {
    local target="$1"
    python3 - "$target" <<'PYEOF'
import errno, os, stat, sys

target = sys.argv[1]
if not os.path.isabs(target) or "\x00" in target:
    sys.exit(1)
parts = [p for p in target.split("/") if p]
if not parts:
    sys.exit(1)

dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
cur_fd = os.open("/", dir_flags)
try:
    for seg in parts[:-1]:
        nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = nxt
    leaf = parts[-1]
    try:
        st_l = os.lstat(leaf, dir_fd=cur_fd)
    except FileNotFoundError:
        sys.exit(0)
    if stat.S_ISLNK(st_l.st_mode):
        sys.stderr.write(f"Error: Refusing to modify symlink: {target}\n")
        sys.exit(1)
    if not stat.S_ISREG(st_l.st_mode):
        sys.exit(0)
    fd = os.open(leaf, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), dir_fd=cur_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            sys.exit(0)
        # Only zero-fill non-hardlinked small credential files directly on the pinned fd.
        if st.st_nlink == 1 and 0 < st.st_size <= 1048576:
            remaining = st.st_size
            zero_buf = b"\x00" * 65536
            os.lseek(fd, 0, os.SEEK_SET)
            while remaining > 0:
                chunk = min(remaining, len(zero_buf))
                written = os.write(fd, zero_buf[:chunk])
                if written <= 0:
                    break
                remaining -= written
            os.fsync(fd)
    finally:
        os.close(fd)
    os.unlink(leaf, dir_fd=cur_fd)
except OSError as exc:
    if exc.errno in (errno.ELOOP, errno.ENOENT):
        if exc.errno == errno.ELOOP:
            sys.stderr.write(f"Error: Refusing to follow symlink: {target}\n")
            sys.exit(1)
        sys.exit(0)
    sys.exit(1)
finally:
    os.close(cur_fd)
PYEOF
}

_wipe_regular_file "/etc/logxal/config.env"
_wipe_regular_file "/etc/logxal/config_cache.json"
_wipe_regular_file "/etc/logxal/service_allowlist.json"
_wipe_regular_file "/var/lib/logxal/config_cache.json"
_wipe_regular_file "/var/lib/logxal/token.env"

if [[ "$(id -u)" -eq 0 ]]; then
    for _ctl in /bin/systemctl /usr/bin/systemctl; do
        if [[ -x "$_ctl" ]]; then
            "$_ctl" disable logxal-agent.service 2>/dev/null || true
            if command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                "$_ctl" reset-failed logxal-agent-uninstall-stop 2>/dev/null || true
                systemd-run --no-block --collect --unit=logxal-agent-uninstall-stop \
                    --description="Stop logxal-agent after remote uninstall cleanup" \
                    -- "$_ctl" stop logxal-agent.service >/dev/null 2>&1 || true
            fi
            break
        fi
    done
fi

exit 0
