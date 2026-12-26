"""Confined non-root socket-to-PID reader helper (`AG-09` / `LIVE-12`).

Keeps `subprocess` invocations isolated from `collectors/security_runtime.py`
(mirroring `utils/auth_journal_reader.py`), reading cross-UID socket ownership
via zero-argument `/opt/logxal/logxal-agent/sudoers-ops/op_security_net.sh`.
"""

from __future__ import annotations

import ipaddress
import os
import subprocess
import threading
import time


def normalize_socket_endpoint(endpoint: str) -> str:
    """Canonicalize IPv4/IPv6/dual-stack socket endpoints (`[::]:80`, `:::80`, `*:80`) for matching."""
    raw = (endpoint or "").strip()
    if not raw or ":" not in raw:
        return raw
    if raw.startswith("[") and "]:" in raw:
        host_part, port_part = raw[1:].split("]:", 1)
    else:
        host_part, port_part = raw.rsplit(":", 1)
    host_clean = host_part.split("%", 1)[0].strip()
    if host_clean == "*":
        return f"0.0.0.0:{port_part}"
    try:
        ip_obj = ipaddress.ip_address(host_clean)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                return f"{ip_obj.ipv4_mapped}:{port_part}"
            return f"[{ip_obj}]:{port_part}"
        return f"{ip_obj}:{port_part}"
    except ValueError:
        return raw

_SECURITY_NET_WRAPPER = "/opt/logxal/logxal-agent/sudoers-ops/op_security_net.sh"
_SAFE_NET_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}

_NET_PID_CACHE_TTL_SECONDS = 180.0
_NET_PID_FORCE_MIN_INTERVAL_SECONDS = 15.0
_CACHE_LOCK = threading.Lock()
_CACHED_PID_MAP: dict[tuple[str, str, str], tuple[int | None, str]] = {}
_CACHE_KEY: tuple[int | None, str] | None = None
_CACHE_MONOTONIC: float | None = None


def reset_net_pid_cache() -> None:
    """Clear the cached sudo socket PID map (used by tests)."""
    global _CACHED_PID_MAP, _CACHE_KEY, _CACHE_MONOTONIC
    with _CACHE_LOCK:
        _CACHED_PID_MAP = {}
        _CACHE_KEY = None
        _CACHE_MONOTONIC = None


def read_net_pid_map(
    *,
    euid: int | None = None,
    force_refresh: bool = False,
) -> dict[tuple[str, str, str], tuple[int | None, str]]:
    """Invoke confined op_security_net.sh when non-root to resolve cross-UID socket PID/comm (180s TTL)."""
    global _CACHED_PID_MAP, _CACHE_KEY, _CACHE_MONOTONIC
    eff_euid = euid if euid is not None else (os.geteuid() if hasattr(os, "geteuid") else 0)
    if eff_euid == 0 or not os.path.isfile(_SECURITY_NET_WRAPPER):
        return {}

    now = time.monotonic()
    cur_key = (int(eff_euid), _SECURITY_NET_WRAPPER)
    with _CACHE_LOCK:
        if _CACHE_MONOTONIC is not None and _CACHE_KEY == cur_key:
            age = now - _CACHE_MONOTONIC
            if not force_refresh and age < _NET_PID_CACHE_TTL_SECONDS:
                return dict(_CACHED_PID_MAP)
            if force_refresh and age < _NET_PID_FORCE_MIN_INTERVAL_SECONDS:
                return dict(_CACHED_PID_MAP)

    try:
        res = subprocess.run(
            ["sudo", "-n", _SECURITY_NET_WRAPPER],
            capture_output=True,
            text=True,
            timeout=3.0,
            env=_SAFE_NET_ENV,
            shell=False,
        )
        if res.returncode != 0 or not res.stdout:
            return {}
    except Exception:
        return {}

    mapping: dict[tuple[str, str, str], tuple[int | None, str]] = {}
    for line in res.stdout.splitlines():
        parts = line.split("|")
        if len(parts) != 6:
            continue
        _proto, state, laddr, raddr, pid_str, comm = parts
        pid_val = int(pid_str) if pid_str.isdigit() else None
        comm_val = comm.strip() or "unknown"
        if pid_val or comm_val != "unknown":
            norm_l = normalize_socket_endpoint(laddr)
            norm_r = normalize_socket_endpoint(raddr)
            st_upper = state.upper()
            mapping[(st_upper, norm_l, norm_r)] = (pid_val, comm_val)
            if st_upper == "LISTEN":
                mapping[(st_upper, norm_l, "*")] = (pid_val, comm_val)
                if norm_l.startswith("["):
                    mapping[(st_upper, norm_l, "[::]:*")] = (pid_val, comm_val)
            if laddr.startswith("*:"):
                port_s = laddr.split(":", 1)[1]
                mapping[(st_upper, f"[::]:{port_s}", norm_r)] = (pid_val, comm_val)
                if st_upper == "LISTEN":
                    mapping[(st_upper, f"[::]:{port_s}", "*")] = (pid_val, comm_val)
                    mapping[(st_upper, f"[::]:{port_s}", "[::]:*")] = (pid_val, comm_val)
                    mapping[(st_upper, f"0.0.0.0:{port_s}", "*")] = (pid_val, comm_val)
    with _CACHE_LOCK:
        _CACHED_PID_MAP = dict(mapping)
        _CACHE_KEY = cur_key
        _CACHE_MONOTONIC = time.monotonic()
    return mapping
