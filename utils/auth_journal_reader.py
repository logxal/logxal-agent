"""Read-only bounded journald SSH auth fallback reader for hosts without `/var/log/auth.log`."""

from __future__ import annotations

import os
import subprocess
from typing import Any

from utils.logger import get_logger

logger = get_logger("utils.auth_journal_reader")

SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}

OP_JOURNALCTL_PATH = "/opt/logxal/logxal-agent/sudoers-ops/op_journalctl.sh"
_SSH_UNITS = ("ssh", "sshd")


def _tail_overlap_delta(prev_lines: list[str], curr_lines: list[str]) -> list[str]:
    """Return only newly appended lines given two overlapping trailing journald snapshots."""
    if not curr_lines:
        return []
    if not prev_lines:
        return list(curr_lines)
    max_overlap = min(len(prev_lines), len(curr_lines))
    for k in range(max_overlap, 0, -1):
        if prev_lines[-k:] == curr_lines[:k]:
            return list(curr_lines[k:])
    return list(curr_lines)


def _is_permission_error(text: str) -> bool:
    low = (text or "").lower()
    return any(
        marker in low
        for marker in (
            "permission denied",
            "password is required",
            "a terminal is required",
            "not allowed to execute",
            "may not run sudo",
            "not in the systemd-journal",
            "insufficient permissions",
        )
    )


class JournaldAuthReader:
    """Bounded, non-overlapping incremental reader for SSH journald units (`ssh` / `sshd`)."""

    def __init__(
        self,
        *,
        units: tuple[str, ...] = _SSH_UNITS,
        timeout_s: float = 4.0,
        reprobe_interval_ticks: int = 20,
    ) -> None:
        self._units = units
        self._timeout_s = timeout_s
        self._reprobe_interval_ticks = max(1, int(reprobe_interval_ticks))
        self._prev_lines: dict[str, list[str]] = {}
        self._cached_active_units: list[str] | None = None
        self._ticks_since_probe: int = 0
        self.last_status: dict[str, Any] = {
            "available": False,
            "permission_denied": False,
            "active_units": [],
            "error": None,
        }

    def _query_unit(self, unit: str) -> tuple[bool, list[str], str]:
        wrapper = OP_JOURNALCTL_PATH
        use_wrapper = os.geteuid() != 0 and os.path.isfile(wrapper)
        cmd = (
            ["sudo", "-n", wrapper, unit]
            if use_wrapper
            else ["journalctl", "--no-pager", "-n", "50", "-u", unit]
        )
        try:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self._timeout_s,
                stdin=subprocess.DEVNULL,
                shell=False,
                env=SAFE_ENV,
            )
        except FileNotFoundError:
            return False, [], "journalctl_not_found"
        except subprocess.TimeoutExpired:
            return False, [], "journalctl_timeout"
        except OSError as exc:
            return False, [], str(exc)

        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            return False, [], err or f"exit_{res.returncode}"

        lines = [ln for ln in (res.stdout or "").splitlines() if ln.strip() and not ln.startswith("-- No entries --")]
        return True, lines, ""

    def read_delta(self, *, prime_only: bool = False) -> tuple[str, dict[str, Any]]:
        """Read new journald lines since the previous call across `ssh` and `sshd` units."""
        new_lines: list[str] = []
        active_units: list[str] = []
        any_ok = False
        perm_denied = False
        last_err: str | None = None

        used_cache = (
            bool(self._cached_active_units)
            and self._ticks_since_probe < self._reprobe_interval_ticks
        )
        units_to_query: list[str] = (
            list(self._cached_active_units or ()) if used_cache else list(self._units)
        )
        if used_cache:
            self._ticks_since_probe += 1
        else:
            self._ticks_since_probe = 0

        seen_snapshots: set[tuple[str, ...]] = set()
        seen_lines_this_tick: set[str] = set()

        def _probe_units(batch: list[str], *, check_cache_failure: bool) -> bool:
            nonlocal any_ok, perm_denied, last_err
            failed_cached = False
            for unit in batch:
                ok, lines, err = self._query_unit(unit)
                if ok:
                    any_ok = True
                    if lines:
                        snap_key = tuple(lines)
                        if snap_key in seen_snapshots:
                            # Alias unit (e.g. `sshd` mirroring `ssh`) — avoid double-counting identical lines.
                            self._prev_lines[unit] = lines
                            continue
                        seen_snapshots.add(snap_key)
                        active_units.append(unit)
                        prev = self._prev_lines.get(unit, [])
                        delta = _tail_overlap_delta(prev, lines)
                        self._prev_lines[unit] = lines
                        if not prime_only:
                            for ln in delta:
                                if ln not in seen_lines_this_tick:
                                    seen_lines_this_tick.add(ln)
                                    new_lines.append(ln)
                    else:
                        self._prev_lines.setdefault(unit, [])
                else:
                    if check_cache_failure:
                        failed_cached = True
                    if _is_permission_error(err):
                        perm_denied = True
                    if err:
                        last_err = err
            return failed_cached

        cache_unit_failed = _probe_units(units_to_query, check_cache_failure=used_cache)
        if cache_unit_failed:
            # Invalidate stale cached unit and immediately re-probe remaining units on failure.
            self._cached_active_units = None
            self._ticks_since_probe = 0
            remaining_units = [u for u in self._units if u not in units_to_query]
            _probe_units(remaining_units, check_cache_failure=False)

        if active_units and not perm_denied:
            self._cached_active_units = list(active_units)
        elif not used_cache:
            self._cached_active_units = None

        status = {
            "available": any_ok and not perm_denied,
            "permission_denied": perm_denied,
            "active_units": active_units,
            "error": None if any_ok else last_err,
        }
        self.last_status = status
        return ("\n".join(new_lines), status)
