"""
logxal Agent — Restart & Package Maintenance Grace Period Tracker

Tracks when the agent executes a service restart command OR when host package
managers (`dpkg`, `apt-get`, `unattended-upgrade`) perform upgrades / mass
daemon restarts so transient connection-refused/502 log bursts are suppressed
cleanly during the grace window.

IMPORTANT: Never detect dpkg/apt activity via `os.path.exists` on lock files
because `/var/lib/dpkg/lock-frontend` and `/var/lib/apt/lists/lock` always
exist on Ubuntu (`fcntl` advisory locks). Detect running processes instead.
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from typing import Any

import psutil

from utils.logger import get_logger

logger = get_logger("utils.restart_grace")

# Suppress transient connection errors for 2 minutes after a restart or upgrade.
RESTART_GRACE_SECONDS = 2 * 60
POST_RESTART_WATCH_SECONDS = 15 * 60

_PKG_MAINTENANCE_CACHE_SECONDS = 5.0
_LISTENING_PORTS_CACHE_TTL_SECONDS = 15.0
_MASS_RESTART_WINDOW_SECONDS = 30.0
_MASS_RESTART_THRESHOLD = 3
_MAX_RECENT_UNIT_RESTARTS = 64

_PKG_PROCESS_NAMES = frozenset({
    "dpkg",
    "apt-get",
    "apt",
    "aptitude",
    "unattended-upgr",
    "unattended-upgrade",
    "apt.systemd.daily",
    "needrestart",
    "debconf",
    "frontend",
})

_IGNORED_SYSTEMD_UNITS = frozenset({
    "logxal-redis-memcheck.service",
    "apt-daily.service",
    "apt-daily-upgrade.service",
    "phpsessionclean.service",
    "logrotate.service",
})

_lock = threading.Lock()
_last_restart_monotonic: float | None = None
_last_restart_command: str | None = None
_last_pkg_check_monotonic: float = 0.0
_last_pkg_check_active: bool = False
_last_ports_cache_monotonic: float | None = None
_cached_listening_ports: list[int] = []
_recent_unit_restarts: deque[tuple[float, str]] = deque()


def reset_host_context_cache() -> None:
    """Reset the cached listening-port snapshot (used by unit tests)."""
    global _last_ports_cache_monotonic, _cached_listening_ports
    with _lock:
        _last_ports_cache_monotonic = None
        _cached_listening_ports = []


def record_restart(command_text: str) -> None:
    """
    Record that a restart command or maintenance cascade was observed.

    Uses monotonic time so that wall-clock changes do not break the grace window.
    """
    global _last_restart_monotonic, _last_restart_command
    now = time.monotonic()
    with _lock:
        _last_restart_monotonic = now
        _last_restart_command = command_text
    logger.info("restart_recorded", command=command_text, grace_seconds=RESTART_GRACE_SECONDS)


def record_service_restart(unit_name: str) -> bool:
    """
    Record a systemd service stop/restart event and trigger maintenance grace when
    >= 3 distinct host services restart within 30 seconds.
    """
    clean_unit = (unit_name or "").strip().lower()
    if not clean_unit or clean_unit.startswith("run-u") or clean_unit in _IGNORED_SYSTEMD_UNITS:
        return False

    now = time.monotonic()
    triggered = False
    with _lock:
        watch_cutoff = now - POST_RESTART_WATCH_SECONDS
        while _recent_unit_restarts and _recent_unit_restarts[0][0] < watch_cutoff:
            _recent_unit_restarts.popleft()
        _recent_unit_restarts.append((now, clean_unit))
        while len(_recent_unit_restarts) > _MAX_RECENT_UNIT_RESTARTS:
            _recent_unit_restarts.popleft()
        cascade_cutoff = now - _MASS_RESTART_WINDOW_SECONDS
        distinct_units = {u for ts, u in _recent_unit_restarts if ts >= cascade_cutoff}
        if len(distinct_units) >= _MASS_RESTART_THRESHOLD:
            triggered = True
    if triggered:
        record_restart("systemd_mass_restart_cascade")
    return triggered


def _probe_active_package_maintenance() -> bool:
    """Check running processes via psutil (never lock-file existence) for apt/dpkg/unattended-upgrade."""
    try:
        for proc in psutil.process_iter(["name", "cmdline"]):
            info = proc.info or {}
            name = str(info.get("name") or "").strip().lower()
            if name in _PKG_PROCESS_NAMES:
                # Ignore generic `frontend` unless debconf is in cmdline
                if name == "frontend":
                    cmd = " ".join(str(x) for x in (info.get("cmdline") or ())).lower()
                    if "debconf" not in cmd:
                        continue
                return True
            cmdline = " ".join(str(x) for x in (info.get("cmdline") or ())).lower()
            if "/usr/bin/unattended-upgrade" in cmdline or "apt-daily-upgrade" in cmdline:
                return True
    except (psutil.Error, OSError):
        return False
    return False


def is_package_maintenance_active() -> bool:
    """
    Return True while dpkg/apt/unattended-upgrade is actively running, extending
    the grace window automatically upon completion for post-upgrade settle.
    """
    global _last_pkg_check_monotonic, _last_pkg_check_active
    now = time.monotonic()
    with _lock:
        if (now - _last_pkg_check_monotonic) < _PKG_MAINTENANCE_CACHE_SECONDS:
            return _last_pkg_check_active

    active = _probe_active_package_maintenance()
    with _lock:
        _last_pkg_check_monotonic = now
        _last_pkg_check_active = active

    if active:
        record_restart("unattended_upgrade_or_dpkg")
    return active


def is_in_grace_window() -> bool:
    """
    Return True if the agent is currently within a restart or active package
    maintenance grace window.
    """
    if is_package_maintenance_active():
        return True
    with _lock:
        last = _last_restart_monotonic
    if last is None:
        return False
    return (time.monotonic() - last) <= RESTART_GRACE_SECONDS


def get_last_restart_command() -> str | None:
    """Expose the last restart command (used for debugging/telemetry)."""
    with _lock:
        return _last_restart_command


def get_post_restart_context(now_mono: float | None = None) -> dict[str, Any] | None:
    """
    Return deploy/restart watch context during minutes 2..15 after a service restart
    so `app_impact` and AI diagnosis correlate fresh crashes with recent restarts.
    Returns None during active 2-min maintenance grace or after 15 minutes.
    """
    if is_in_grace_window():
        return None
    cur = time.monotonic() if now_mono is None else float(now_mono)
    latest_ts: float | None = None
    latest_svc: str | None = None
    with _lock:
        if _last_restart_monotonic is not None:
            latest_ts = _last_restart_monotonic
            latest_svc = _last_restart_command
        if _recent_unit_restarts:
            u_ts, u_name = _recent_unit_restarts[-1]
            if latest_ts is None or u_ts >= latest_ts:
                latest_ts = u_ts
                latest_svc = u_name
    if latest_ts is None or not latest_svc:
        return None
    elapsed = cur - latest_ts
    if elapsed < 0 or elapsed > POST_RESTART_WATCH_SECONDS:
        return None
    return {
        "active": True,
        "service": str(latest_svc)[:80],
        "minutes_since_restart": round(elapsed / 60.0, 1),
    }


def get_recent_unit_restarts(window_seconds: float = 90.0) -> list[str]:
    """Return distinct systemd units observed restarting within `window_seconds`."""
    now = time.monotonic()
    cutoff = now - max(1.0, float(window_seconds))
    seen: list[str] = []
    with _lock:
        for ts_mono, unit_name in reversed(_recent_unit_restarts):
            if ts_mono < cutoff:
                break
            if unit_name not in seen:
                seen.append(unit_name)
                if len(seen) >= 8:
                    break
    return seen


def _get_cached_listening_ports() -> list[int]:
    """Sample local listening ports via psutil with a 15s TTL cache to avoid /proc/net storms."""
    global _last_ports_cache_monotonic, _cached_listening_ports
    now = time.monotonic()
    with _lock:
        if (
            _last_ports_cache_monotonic is not None
            and (now - _last_ports_cache_monotonic) < _LISTENING_PORTS_CACHE_TTL_SECONDS
        ):
            return list(_cached_listening_ports)

    listening_ports: list[int] = []
    try:
        seen_ports: set[int] = set()
        for conn in psutil.net_connections(kind="inet"):
            laddr = getattr(conn, "laddr", None)
            if getattr(conn, "status", None) == psutil.CONN_LISTEN and laddr and hasattr(laddr, "port"):
                port_val = int(laddr.port)
                if port_val > 0 and port_val not in seen_ports:
                    seen_ports.add(port_val)
        listening_ports = sorted(seen_ports)[:16]
    except (psutil.Error, OSError, AttributeError, ValueError):
        listening_ports = []

    with _lock:
        _last_ports_cache_monotonic = time.monotonic()
        _cached_listening_ports = list(listening_ports)
    return listening_ports


def build_host_context_snapshot(
    *,
    max_bytes: int = 1500,
) -> dict[str, Any]:
    """Build a compact <= 1.5 KB snapshot of local restarts, maintenance, and listeners (`WS 3.3`)."""
    ctx: dict[str, Any] = {
        "recent_unit_restarts": get_recent_unit_restarts(90.0),
        "maintenance_active": bool(is_in_grace_window()),
        "listening_ports": _get_cached_listening_ports(),
    }
    encoded = json.dumps(ctx, separators=(",", ":"), default=str)
    if len(encoded.encode("utf-8")) > max_bytes:
        ctx["recent_unit_restarts"] = ctx["recent_unit_restarts"][:4]
        ctx["listening_ports"] = ctx["listening_ports"][:8]
    return ctx

