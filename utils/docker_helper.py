"""
Shared Docker invocation helper preserving host least-privilege (no `docker` OS group).

Routes read-only Docker telemetry through `/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh`
and deployment engine commands through `/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh` when
running on hardened VPS hosts, with automatic fallback for dev/root/CI environments.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time

_READONLY_WRAPPER = "/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh"
_DEPLOY_WRAPPER = "/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh"

_RO_CACHE_TTL_SECONDS: float = 3600.0
_TIMEOUT_BACKOFF_SECONDS: float = 45.0
_CACHE_LOCK = threading.Lock()
_CACHED_RO_PREFIX: list[str] | None = None
_CACHE_EXPIRES_AT: float = 0.0
_CONSECUTIVE_TIMEOUTS: int = 0


_SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}


def is_docker_available() -> bool:
    """Lightweight unprivileged check for Docker CLI and local daemon socket presence."""
    return shutil.which("docker") is not None and (
        os.path.exists("/var/run/docker.sock") or os.path.exists("/run/docker.sock")
    )


def resolve_docker_readonly_command(subcmd_args: list[str]) -> list[str]:
    """Build argv for a read-only Docker query (`ps`, `info`, `inspect`, `port`, `logs`)."""
    global _CACHED_RO_PREFIX, _CACHE_EXPIRES_AT, _CONSECUTIVE_TIMEOUTS
    with _CACHE_LOCK:
        now = time.monotonic()
        if _CACHED_RO_PREFIX is not None and now < _CACHE_EXPIRES_AT:
            return [*_CACHED_RO_PREFIX, *subcmd_args]

        if os.name == "posix" and os.geteuid() != 0 and os.path.isfile(_READONLY_WRAPPER):
            try:
                probe = subprocess.run(
                    ["sudo", "-n", _READONLY_WRAPPER, "--version"],
                    capture_output=True,
                    timeout=8,
                    env=_SAFE_ENV,
                    shell=False,
                )
                _CONSECUTIVE_TIMEOUTS = 0
                if probe.returncode == 0:
                    _CACHED_RO_PREFIX = ["sudo", "-n", _READONLY_WRAPPER]
                else:
                    _CACHED_RO_PREFIX = ["docker"]
                _CACHE_EXPIRES_AT = time.monotonic() + _RO_CACHE_TTL_SECONDS
            except subprocess.TimeoutExpired:
                _CONSECUTIVE_TIMEOUTS += 1
                if _CONSECUTIVE_TIMEOUTS >= 2:
                    # Short cooldown after consecutive timeouts so transient CPU spikes recover cleanly without spamming --version.
                    _CACHED_RO_PREFIX = ["docker"]
                    _CACHE_EXPIRES_AT = time.monotonic() + _TIMEOUT_BACKOFF_SECONDS
                return ["docker", *subcmd_args]
            except Exception:
                _CONSECUTIVE_TIMEOUTS = 0
                _CACHED_RO_PREFIX = ["docker"]
                _CACHE_EXPIRES_AT = time.monotonic() + _RO_CACHE_TTL_SECONDS
        else:
            _CONSECUTIVE_TIMEOUTS = 0
            _CACHED_RO_PREFIX = ["docker"]
            _CACHE_EXPIRES_AT = now + _RO_CACHE_TTL_SECONDS
        return [*_CACHED_RO_PREFIX, *subcmd_args]


def reset_docker_helper_cache() -> None:
    global _CACHED_RO_PREFIX, _CACHE_EXPIRES_AT, _CONSECUTIVE_TIMEOUTS
    with _CACHE_LOCK:
        _CACHED_RO_PREFIX = None
        _CACHE_EXPIRES_AT = 0.0
        _CONSECUTIVE_TIMEOUTS = 0
