"""
logxal Agent — Process Health Monitor

Monitors a configurable list of processes and detects when one stops.
Also monitors Docker containers for unexpected exits.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import json as json_mod
import time
from typing import Optional

import psutil

from utils.docker_helper import resolve_docker_readonly_command
from utils.logger import get_logger

logger = get_logger("collectors.processes")

# Minimal safe environment for subprocess calls (Docker check)
SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}

_DOCKER_PERMISSION_DENIED_LAST: Optional[float] = None
_DOCKER_PERMISSION_DENIED_COOLDOWN_SECONDS = 24 * 60 * 60
_LAST_DOCKER_QUERY_OK: bool = True
_DOCKER_PERMISSION_DENIED_ACTIVE: bool = False
_LAST_PM2_QUERY_OK: bool = True

_DOCKER_PS_CACHE_TTL_SECONDS = 60.0
_DOCKER_PS_CACHE_TS: Optional[float] = None
_DOCKER_PS_CACHE_MONITORED: Optional[frozenset[str]] = None
_DOCKER_PS_CACHE_SHIM_PIDS: Optional[frozenset[int]] = None


def reset_docker_ps_cache() -> None:
    """Clear the healthy Docker ps TTL cache (used by tests)."""
    global _DOCKER_PS_CACHE_TS, _DOCKER_PS_CACHE_MONITORED, _DOCKER_PS_CACHE_SHIM_PIDS
    _DOCKER_PS_CACHE_TS = None
    _DOCKER_PS_CACHE_MONITORED = None
    _DOCKER_PS_CACHE_SHIM_PIDS = None


def _sample_docker_shim_pids() -> Optional[frozenset[int]]:
    """Sample running containerd-shim/docker-proxy PIDs via unprivileged psutil so crashes invalidate cache immediately."""
    pids: set[int] = set()
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            info = proc.info or {}
            name = str(info.get("name") or "").lower()
            if "containerd-shim" in name or name == "docker-proxy":
                pid_val = info.get("pid")
                if isinstance(pid_val, int):
                    pids.add(pid_val)
    except (psutil.Error, OSError):
        return None
    return frozenset(pids)


def docker_health_query_succeeded() -> bool:
    """Return True only when the latest Docker ps probe succeeded without errors."""
    return _LAST_DOCKER_QUERY_OK and not _DOCKER_PERMISSION_DENIED_ACTIVE


def pm2_health_query_succeeded() -> bool:
    """Return True only when the latest PM2 jlist query succeeded against an active PM2 daemon."""
    return _LAST_PM2_QUERY_OK

# Known process name aliases — maps a monitored name to all its
# possible running process names. This avoids both false positives
# (substring "redis" matching "credis-tool") and false negatives.
_PROCESS_ALIASES: dict[str, set[str]] = {
    "nginx": {"nginx"},
    "apache2": {"apache2"},
    "httpd": {"httpd"},
    "postgres": {"postgres", "postgresql"},
    "postgresql": {"postgres", "postgresql"},
    "mysql": {"mysql", "mysqld", "mariadbd"},
    "mysqld": {"mysql", "mysqld", "mariadbd"},
    "mariadb": {"mariadbd", "mysqld", "mysql"},
    "mariadbd": {"mariadbd", "mysqld", "mysql"},
    "redis-server": {"redis-server"},
    "redis": {"redis-server"},
    "docker": {"dockerd", "docker"},
    "pm2": {"pm2"},
    "rabbitmq-server": {"beam.smp", "rabbitmq-server"},
    "elasticsearch": {"java", "elasticsearch"},
    "grafana-server": {"grafana", "grafana-server"},
    # Dev processes aliases
    "nextjs": {"node", "npm", "bun", "deno", "next-server"},
    "nextjs_app": {"node", "npm", "bun", "deno", "next-server"},
    "nodejs": {"node", "npm", "bun", "deno"},
    "node_app": {"node", "npm", "bun", "deno"},
    "uvicorn": {"uvicorn", "python", "python3"},
    "uvicorn_app": {"uvicorn", "python", "python3"},
    "gunicorn": {"gunicorn", "python", "python3"},
    "gunicorn_app": {"gunicorn", "python", "python3"},
    "django-dev": {"python", "python3"},
    "laravel-dev": {"php", "php8.1", "php8.2", "php8.3", "php8.4"},
    "php-fpm": {"php-fpm", "php-fpm8.1", "php-fpm8.2", "php-fpm8.3", "php-fpm8.4"},
    "puma": {"ruby", "puma"},
}


def _match_process_alias(pname: str, expected_names: set[str]) -> bool:
    """Match process comm/name including versioned python3.X and truncated Linux 15-char `next-server (v1`."""
    if pname in expected_names:
        return True
    if "python3" in expected_names and pname.startswith("python3."):
        return True
    if "next-server" in expected_names and pname.startswith("next-server"):
        return True
    return False

# Interpreted runtimes whose generic interpreter binary (e.g. python3/node/php/ruby)
# would otherwise self-match unrelated processes (including logxal-agent's own python3 PID).
# Require matching cmdline keywords on a non-self process when matching via the interpreter.
_INTERPRETED_CMDLINE_HINTS: dict[str, tuple[str, ...]] = {
    "uvicorn": ("uvicorn",),
    "uvicorn_app": ("uvicorn",),
    "gunicorn": ("gunicorn",),
    "gunicorn_app": ("gunicorn",),
    "django-dev": ("manage.py", "django"),
    "nextjs": ("next", "next-server"),
    "nextjs_app": ("next", "next-server"),
    "laravel-dev": ("artisan",),
    "puma": ("puma",),
    "elasticsearch": ("elasticsearch",),
    "rabbitmq-server": ("rabbit",),
}


def _get_running_process_snapshot() -> tuple[set[str], list[tuple[str, str]]]:
    """Return (process_names_set, [(name_lower, cmdline_lower), ...]) excluding self PID."""
    self_pid = os.getpid()
    names: set[str] = set()
    entries: list[tuple[str, str]] = []
    for proc in psutil.process_iter(["pid", "name", "cmdline"]):
        try:
            if proc.info.get("pid") == self_pid:
                continue
            name = (proc.info.get("name") or "").lower()
            if not name:
                continue
            raw_cmd = proc.info.get("cmdline") or []
            cmdline = " ".join(raw_cmd).lower() if isinstance(raw_cmd, (list, tuple)) else str(raw_cmd).lower()
            if "logxal-agent" in cmdline:
                continue
            names.add(name)
            if name == "pm2" or name.startswith("pm2 ") or ("pm2" in cmdline and "god daemon" in cmdline):
                names.add("pm2")
            entries.append((name, cmdline))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return names, entries


def get_running_process_names() -> set[str]:
    """
    Get the set of all currently running process names (excluding logxal-agent itself).
    Uses psutil.process_iter which is efficient and doesn't fork.
    """
    names, _ = _get_running_process_snapshot()
    return names


def check_processes(monitored: list[str]) -> list[dict]:
    """
    Check which monitored processes are NOT running.

    Args:
        monitored: list of process names to check (e.g., ["nginx", "redis-server"])

    Returns:
        List of incident dicts for each process that is down.
    """
    running, entries = _get_running_process_snapshot()
    incidents: list[dict] = []

    for proc_name in monitored:
        if proc_name.startswith("docker:") or proc_name.startswith("pm2:"):
            continue

        name_lower = proc_name.lower()
        cmdline_hints = _INTERPRETED_CMDLINE_HINTS.get(name_lower)
        expected_names = _PROCESS_ALIASES.get(name_lower, {name_lower})

        if cmdline_hints:
            is_running = any(
                (_match_process_alias(pname, expected_names) and (pname == name_lower or any(h in pcmd for h in cmdline_hints)))
                for pname, pcmd in entries
            )
        else:
            is_running = any(_match_process_alias(pname, expected_names) for pname in running)

        if not is_running:
            incidents.append({
                "type": "process_down",
                "process_name": proc_name,
                "severity": "critical",
                "description": f"{proc_name} is not running",
            })
            logger.warning("process_down_detected", process=proc_name)

    return incidents


def check_docker_containers(monitored: list[str]) -> list[dict]:
    """
    Check for Docker containers that have exited unexpectedly or are missing.
    Only runs if Docker is installed.

    Args:
        monitored: list of process names, looking for 'docker:' prefixed ones.

    Returns:
        List of incident dicts for unexpectedly exited/missing containers.
    """
    global _DOCKER_PERMISSION_DENIED_LAST, _LAST_DOCKER_QUERY_OK, _DOCKER_PERMISSION_DENIED_ACTIVE

    if not shutil.which("docker"):
        _LAST_DOCKER_QUERY_OK = True
        _DOCKER_PERMISSION_DENIED_ACTIVE = False
        return []

    monitored_dockers = {m[7:] for m in monitored if m.startswith("docker:")}
    if not monitored_dockers:
        _LAST_DOCKER_QUERY_OK = True
        _DOCKER_PERMISSION_DENIED_ACTIVE = False
        return []

    global _DOCKER_PS_CACHE_TS, _DOCKER_PS_CACHE_MONITORED, _DOCKER_PS_CACHE_SHIM_PIDS
    monitored_frozen = frozenset(monitored_dockers)
    now_mono = time.monotonic()
    shim_pids = _sample_docker_shim_pids()
    if (
        _DOCKER_PS_CACHE_TS is not None
        and _LAST_DOCKER_QUERY_OK
        and not _DOCKER_PERMISSION_DENIED_ACTIVE
        and (now_mono - _DOCKER_PS_CACHE_TS) < _DOCKER_PS_CACHE_TTL_SECONDS
        and _DOCKER_PS_CACHE_MONITORED == monitored_frozen
        and bool(shim_pids)
        and shim_pids == _DOCKER_PS_CACHE_SHIM_PIDS
    ):
        return []

    incidents: list[dict] = []

    try:
        # First, check all containers (running or exited) to find missing ones and unexpected exits
        docker_ps_argv = resolve_docker_readonly_command(["ps", "--all", "--format", "{{json .}}"])
        result = subprocess.run(
            docker_ps_argv,
            capture_output=True,
            text=True,
            timeout=10,
            env=SAFE_ENV,
            shell=False,
        )

        if result.returncode != 0:
            _LAST_DOCKER_QUERY_OK = False
            stderr = (result.stderr or "").strip()
            stderr_lower = stderr.lower()
            if any(
                marker in stderr_lower
                for marker in (
                    "permission denied",
                    "eacces",
                    "operation not permitted",
                    "eperm",
                    "password is required",
                    "a terminal is required",
                    "not allowed to execute",
                    "may not run sudo",
                )
            ):
                _DOCKER_PERMISSION_DENIED_ACTIVE = True
                now = time.monotonic()
                if (
                    _DOCKER_PERMISSION_DENIED_LAST is None
                    or (now - _DOCKER_PERMISSION_DENIED_LAST) >= _DOCKER_PERMISSION_DENIED_COOLDOWN_SECONDS
                ):
                    _DOCKER_PERMISSION_DENIED_LAST = now
                    incidents.append({
                        "type": "monitoring_permission_denied",
                        "process_name": "docker",
                        "severity": "warning",
                        "description": "Insufficient privileges to query Docker (docker ps permission denied).",
                        "health_signals": {"docker": {"stderr": stderr}},
                    })
                return incidents
            _DOCKER_PERMISSION_DENIED_ACTIVE = False
            logger.debug("docker_check_skipped", reason="docker command failed", stderr=stderr[:200])
            return []

        _LAST_DOCKER_QUERY_OK = True
        _DOCKER_PERMISSION_DENIED_ACTIVE = False
        seen_containers = set()

        for line in result.stdout.strip().splitlines():
            if not line:
                continue
            try:
                container = json_mod.loads(line)
                name = container.get("Names", "unknown")
                status = container.get("Status", "")
                
                # Keep track of what we see so we can check if monitored ones are missing completely
                seen_containers.add(name)

                # ONLY process if it's monitored
                if name in monitored_dockers:
                    status_lower = status.lower()
                    if "unhealthy" in status_lower:
                        incidents.append({
                            "type": "docker_unhealthy",
                            "process_name": f"docker:{name}",
                            "severity": "warning",
                            "description": f"Docker container '{name}' is running but unhealthy: {status}",
                        })
                        continue

                    if "restarting" in status_lower:
                        incidents.append({
                            "type": "docker_restart_loop",
                            "process_name": f"docker:{name}",
                            "severity": "warning",
                            "description": f"Docker container '{name}' appears to be restarting: {status}",
                        })
                        continue

                    # Check if exit code is non-zero (unexpected exit)
                    if "Exited" in status and "(0)" not in status:
                        incidents.append({
                            "type": "process_down",
                            "process_name": f"docker:{name}",
                            "severity": "critical",
                            "description": f"Docker container '{name}' exited unexpectedly: {status}",
                        })
                        logger.warning(
                            "docker_container_exited",
                            container=name,
                            status=status,
                        )
                    # If it's monitored and exited with 0, or created but not running, we also consider it down
                    elif not status.startswith("Up"):
                        if not ("Exited" in status and "(0)" not in status):
                            incidents.append({
                                "type": "process_down",
                                "process_name": f"docker:{name}",
                                "severity": "critical",
                                "description": f"Monitored Docker container '{name}' is not running (Status: {status})",
                            })
                            logger.warning(
                                "monitored_docker_down",
                                container=name,
                                status=status,
                            )

            except json_mod.JSONDecodeError:
                continue
                
        # Check if any monitored dockers don't even exist
        for name in monitored_dockers:
            if name not in seen_containers:
                incidents.append({
                    "type": "process_down",
                    "process_name": f"docker:{name}",
                    "severity": "critical",
                    "description": f"Monitored Docker container '{name}' does not exist on this system.",
                })
                logger.warning("monitored_docker_missing", container=name)

        if not incidents:
            _DOCKER_PS_CACHE_TS = now_mono
            _DOCKER_PS_CACHE_MONITORED = monitored_frozen
            _DOCKER_PS_CACHE_SHIM_PIDS = shim_pids
        else:
            reset_docker_ps_cache()

        return incidents

    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        _LAST_DOCKER_QUERY_OK = False
        return []


def _pm2_rpc_socket_exists(sock_path: str) -> bool:
    """Return True if an existing PM2 daemon RPC socket is accessible."""
    return bool(sock_path) and os.path.exists(sock_path) and os.access(sock_path, os.R_OK | os.W_OK)


def find_active_pm2_homes() -> list[tuple[Optional[str], Optional[str]]]:
    """Discover existing running PM2 daemon homes without spawning a new daemon.

    Returns a list of ``(pm2_home, home_dir)`` pairs whose ``rpc.sock`` exists
    and is accessible, preventing ``pm2 jlist`` from spawning an empty rogue
    God Daemon inside logxal-agent's 192M cgroup.
    """
    candidates: list[tuple[Optional[str], Optional[str]]] = []
    seen_homes: set[str] = set()

    def _add_candidate(pm2_home: Optional[str], home_dir: Optional[str]) -> None:
        if not pm2_home:
            return
        norm = os.path.abspath(pm2_home)
        if norm in seen_homes:
            return
        if _pm2_rpc_socket_exists(os.path.join(norm, "rpc.sock")):
            seen_homes.add(norm)
            candidates.append((pm2_home, home_dir or os.path.dirname(norm)))

    env_pm2_home = os.environ.get("PM2_HOME")
    env_home = os.environ.get("HOME")
    if env_pm2_home:
        _add_candidate(env_pm2_home, env_home)
    if env_home:
        _add_candidate(os.path.join(env_home, ".pm2"), env_home)

    for proc in psutil.process_iter(["name", "cmdline"]):
        try:
            raw_cmd = proc.info.get("cmdline") or []
            cmd_str = " ".join(raw_cmd) if isinstance(raw_cmd, (list, tuple)) else str(raw_cmd)
            if "god daemon" in cmd_str.lower() and "(" in cmd_str and ")" in cmd_str:
                start = cmd_str.rfind("(") + 1
                end = cmd_str.rfind(")")
                if start < end:
                    p_home = cmd_str[start:end].strip()
                    if p_home.startswith("/"):
                        _add_candidate(p_home, os.path.dirname(p_home.rstrip("/")))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    _add_candidate("/root/.pm2", "/root")
    if os.path.isdir("/home"):
        try:
            for entry in os.scandir("/home"):
                if entry.is_dir(follow_symlinks=False):
                    _add_candidate(os.path.join(entry.path, ".pm2"), entry.path)
        except OSError:
            pass

    return candidates


def check_pm2_apps(monitored: list[str]) -> list[dict]:
    """
    Check for PM2 apps that are not online.
    Only queries an already-running PM2 daemon (never spawns a rogue daemon).
    """
    global _LAST_PM2_QUERY_OK
    pm2_apps = {m[4:] for m in monitored if m.startswith("pm2:")}
    if not pm2_apps:
        _LAST_PM2_QUERY_OK = True
        return []

    if not shutil.which("pm2"):
        _LAST_PM2_QUERY_OK = False
        return []

    active_homes = find_active_pm2_homes()
    if not active_homes:
        running_names, _ = _get_running_process_snapshot()
        if "pm2" in running_names:
            _LAST_PM2_QUERY_OK = False
            logger.debug("pm2_check_skipped", reason="no_active_pm2_rpc_socket")
            return []
        # No active PM2 God Daemon process or rpc.sock exists -> monitored pm2 apps are down.
        _LAST_PM2_QUERY_OK = True
        return [
            {
                "type": "process_down",
                "process_name": f"pm2:{app_name}",
                "description": f"PM2 daemon is not running; monitored app '{app_name}' is down.",
                "severity": "critical",
            }
            for app_name in sorted(pm2_apps)
        ]

    running_apps: set[str] = set()
    any_list_parsed = False

    for pm2_home, home_dir in active_homes:
        pm2_env = dict(SAFE_ENV)
        if pm2_home:
            pm2_env["PM2_HOME"] = pm2_home
        if home_dir:
            pm2_env["HOME"] = home_dir
        try:
            result = subprocess.run(
                ["pm2", "jlist"],
                capture_output=True,
                text=True,
                timeout=10,
                env=pm2_env,
                shell=False,
            )
            if result.returncode != 0:
                continue
            apps = json_mod.loads(result.stdout)
            if not isinstance(apps, list):
                continue
            any_list_parsed = True
            for app in apps:
                if (
                    isinstance(app, dict)
                    and isinstance(app.get("name"), str)
                    and isinstance(app.get("pm2_env"), dict)
                    and app["pm2_env"].get("status") == "online"
                ):
                    running_apps.add(app["name"])
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError, json_mod.JSONDecodeError):
            continue

    if not any_list_parsed:
        _LAST_PM2_QUERY_OK = False
        return []

    _LAST_PM2_QUERY_OK = True

    incidents: list[dict] = []
    for app in pm2_apps:
        if app not in running_apps:
            incidents.append({
                "type": "process_down",
                "process_name": f"pm2:{app}",
                "severity": "critical",
                "description": f"PM2 app '{app}' is not online.",
            })
            logger.warning("pm2_app_down", app=app)

    return incidents
