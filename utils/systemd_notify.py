"""
Logxal Agent — Non-Blocking Native systemd sd_notify Helper (AG-07 / AG-12)

Sends READY=1, STATUS=..., WATCHDOG=1, and STOPPING=1 directly to $NOTIFY_SOCKET
using a non-blocking AF_UNIX SOCK_DGRAM socket without spawning a `systemd-notify`
subprocess on the asyncio event loop.
"""

from __future__ import annotations

import os
import socket
from typing import Optional


_CACHED_NOTIFY_SOCKET: Optional[str] = None
_CACHED_WATCHDOG_USEC: str = ""


def latch_and_scrub_notify_env() -> None:
    """Capture systemd notify/watchdog env vars in-process and remove them from os.environ.

    Prevents child subprocesses (journalctl, redis-cli, docker, etc.) from inheriting
    NOTIFY_SOCKET and triggering systemd 'reception only permitted for main PID' warnings.
    """
    global _CACHED_NOTIFY_SOCKET, _CACHED_WATCHDOG_USEC
    sock = os.environ.pop("NOTIFY_SOCKET", None)
    if sock:
        _CACHED_NOTIFY_SOCKET = sock
    watchdog = os.environ.pop("WATCHDOG_USEC", None)
    if watchdog:
        _CACHED_WATCHDOG_USEC = watchdog.strip()
    os.environ.pop("WATCHDOG_PID", None)


def reset_notify_env_cache_for_tests() -> None:
    """Reset module-level latched notify environment cache for unit tests."""
    global _CACHED_NOTIFY_SOCKET, _CACHED_WATCHDOG_USEC
    _CACHED_NOTIFY_SOCKET = None
    _CACHED_WATCHDOG_USEC = ""


def sd_notify(state: str, *, socket_path: Optional[str] = None) -> bool:
    """Send an sd_notify datagram directly to $NOTIFY_SOCKET.

    Never blocks the event loop and never spawns a subprocess.
    Returns True if the datagram was dispatched, False if NOTIFY_SOCKET is unset
    or unavailable (e.g. non-systemd hosts / unit tests).
    """
    addr = socket_path if socket_path is not None else (os.environ.get("NOTIFY_SOCKET") or _CACHED_NOTIFY_SOCKET)
    if not addr or not state:
        return False

    # Linux abstract namespace sockets start with '@' -> replace with leading NUL byte
    sock_addr: str | bytes = ("\x00" + addr[1:]).encode("utf-8") if addr.startswith("@") else addr

    sock: Optional[socket.socket] = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.sendto(state.encode("utf-8"), sock_addr)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def notify_ready(status: str = "Agent Running") -> bool:
    clean = (status or "Agent Running").replace("\n", " ").strip()
    return sd_notify(f"READY=1\nSTATUS={clean}")


def notify_status(status: str) -> bool:
    clean = (status or "").replace("\n", " ").strip()
    if not clean:
        return False
    return sd_notify(f"STATUS={clean}")


def notify_watchdog() -> bool:
    return sd_notify("WATCHDOG=1")


def notify_stopping(status: str = "Agent Stopping") -> bool:
    clean = (status or "Agent Stopping").replace("\n", " ").strip()
    return sd_notify(f"STOPPING=1\nSTATUS={clean}")


def get_watchdog_interval_seconds(default_seconds: float = 20.0) -> float:
    """Compute safe watchdog ping interval (half of WATCHDOG_USEC, clamped [5s, 25s])."""
    raw = (os.environ.get("WATCHDOG_USEC") or _CACHED_WATCHDOG_USEC).strip()
    if raw.isdigit():
        usec = int(raw)
        if usec > 0:
            half_sec = (usec / 1_000_000.0) * 0.5
            return max(5.0, min(half_sec, 25.0))
    return max(5.0, min(float(default_seconds), 25.0))
