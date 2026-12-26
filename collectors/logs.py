"""
logxal Agent — Log File Tailing and Anomaly Extraction

Uses watchdog for inotify-based file monitoring (efficient, no polling).
Detects error patterns and security events in log files.
Bridges watchdog's thread-based events to asyncio via asyncio.Queue.

Security events (brute-force SSH, user creation, cron modification)
have their own cooldown (15 min per unique event/IP) to prevent alert flooding
while still ensuring genuine threats are reported.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import stat as stat_mod
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone as tz
from pathlib import Path
from typing import Any, Optional

import psutil

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from collectors.app_impact import evaluate_app_impact
from collectors.sieve import CONNECTION_FAILURE_PATTERN, is_self_agent_log_line, run_sieve
from executor.safe_log_reader import is_sensitive_log_path_denied
from utils.drain_miner import DrainTemplateMiner
from utils.logger import get_logger
from utils.noise_shield import record_noise_shield_event
from utils.redactor import scrub_secrets
from utils.restart_grace import (
    get_last_restart_command,
    get_post_restart_context,
    is_in_grace_window,
    is_package_maintenance_active,
    record_service_restart,
)

logger = get_logger("collectors.logs")

# --- Error Patterns (kept for backward-compatibility imports; sieve.py is primary) ---
LOG_ERROR_PATTERNS = [
    (re.compile(r"OOM killer", re.IGNORECASE), "OOM killer"),
    (re.compile(r"segfault", re.IGNORECASE), "segfault"),
    (re.compile(r"kernel panic", re.IGNORECASE), "kernel panic"),
    (re.compile(r"disk full", re.IGNORECASE), "disk full"),
    (re.compile(r"no space left on device", re.IGNORECASE), "no space left on device"),
    (re.compile(r"connection refused", re.IGNORECASE), "connection refused"),
    (re.compile(r"authentication failure", re.IGNORECASE), "authentication failure"),
    (re.compile(r"\bFATAL\b", re.IGNORECASE), "FATAL error"),
    (re.compile(r"\bpanic:", re.IGNORECASE), "panic"),
    (re.compile(r"out of memory", re.IGNORECASE), "out of memory"),
    (re.compile(r"too many open files", re.IGNORECASE), "too many open files"),
    (re.compile(r"(?:mysql|postgres|redis).*(?:shutdown|crash)", re.IGNORECASE), "database crash"),
]

_LOCAL_TARGET_PORT_RE = re.compile(
    r"(?:127\.0\.0\.1|localhost|\[::1\]|upstream[^\n]{0,40}?):(\d{2,5})\b",
    re.IGNORECASE,
)
_UNIX_SOCKET_TARGET_RE = re.compile(
    r"\bunix:(/[A-Za-z0-9_./-]+\.sock)\b",
    re.IGNORECASE,
)
_PROXY_PROCESS_NAMES = frozenset({"nginx", "caddy", "apache2", "httpd", "system"})
_IMMEDIATE_CRITICAL_LOG_RE = re.compile(
    r"\b(?:OOM|out of memory|segfault|kernel panic|no space left on device|disk full|FATAL)\b",
    re.IGNORECASE,
)


def extract_transient_verify_target(
    lines: list[str],
    process_name: str | None = None,
) -> dict[str, Any] | None:
    """
    Identify transient local connection/service log errors eligible for a short async
    Verify-Before-Alert re-probe (`WS 3.3`). Emergency signals (OOM/FATAL/disk) are
    never delayed, and proxy logs without an explicit upstream port/socket are not
    verified via proxy process existence.
    """
    if not lines:
        return None
    joined = "\n".join(lines)
    if _IMMEDIATE_CRITICAL_LOG_RE.search(joined):
        return None
    if not CONNECTION_FAILURE_PATTERN.search(joined):
        return None
    port_val: int | None = None
    m = _LOCAL_TARGET_PORT_RE.search(joined)
    if m:
        try:
            candidate = int(m.group(1))
            if 1 <= candidate <= 65535:
                port_val = candidate
        except ValueError:
            port_val = None
    unix_sock: str | None = None
    if port_val is None:
        um = _UNIX_SOCKET_TARGET_RE.search(joined)
        if um:
            unix_sock = um.group(1)
    clean_proc = str(process_name or "").strip()[:80] or None
    proc_checkable = clean_proc if (clean_proc and clean_proc.lower() not in _PROXY_PROCESS_NAMES) else None
    if port_val is None and unix_sock is None and proc_checkable is None:
        return None
    return {"port": port_val, "unix_socket": unix_sock, "process_name": clean_proc}


def verify_transient_recovered(target: dict[str, Any]) -> bool:
    """Probe local TCP socket, Unix socket, or non-proxy app process to verify recovery."""
    port_val = target.get("port")
    if isinstance(port_val, int) and 1 <= port_val <= 65535:
        try:
            with socket.create_connection(("127.0.0.1", port_val), timeout=1.0):
                return True
        except OSError:
            return False

    unix_sock = target.get("unix_socket")
    if isinstance(unix_sock, str) and unix_sock.startswith("/") and hasattr(socket, "AF_UNIX"):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as us:
                us.settimeout(1.0)
                us.connect(unix_sock)
                return True
        except OSError:
            return False

    proc_name = str(target.get("process_name") or "").strip().lower()
    _non_db_app_procs = frozenset({
        "node", "nodejs", "python", "python3", "uvicorn", "gunicorn",
        "celery", "ruby", "puma", "php", "php-fpm", "java", "dotnet", "go",
    })
    if (
        proc_name
        and proc_name != "unknown"
        and proc_name not in _PROXY_PROCESS_NAMES
        and not any(proc_name == ap or proc_name.startswith(f"{ap}-") for ap in _non_db_app_procs)
    ):
        try:
            self_pid = os.getpid()
            for proc in psutil.process_iter(["pid", "name", "cmdline"]):
                info = proc.info or {}
                if info.get("pid") == self_pid:
                    continue
                pname = str(info.get("name") or "").strip().lower()
                raw_cmd = info.get("cmdline") or []
                cmdline = " ".join(str(x) for x in raw_cmd).lower() if isinstance(raw_cmd, (list, tuple)) else ""
                if "logxal-agent" in cmdline:
                    continue
                if pname == proc_name or proc_name in cmdline:
                    return True
        except (psutil.Error, OSError):
            return False
    return False


# --- Security Patterns ---
# Each pattern is carefully scoped to avoid false positives from normal system activity.
SECURITY_PATTERNS = {
    "brute_force_ssh": re.compile(
        # Require 'from <addr>' so duplicate 'input_userauth_request: invalid user ... [preauth]'
        # lines without an IP are skipped immediately.
        r"\bsshd\b.*(?:Failed password|Invalid user).*\bfrom\s+",
        re.IGNORECASE,
    ),
    "user_creation": re.compile(
        # Match actual user creation commands in syslog or sudo audit lines, not package descriptions
        r"(?:useradd|adduser)\s*[\[:\(]|sudo:.*COMMAND=[^\n]*(?:/usr/sbin/|/sbin/)?(?:useradd|adduser)\b",
        re.IGNORECASE,
    ),
    "cron_modification": re.compile(
        # Only match actual cron edits: crontab being replaced/edited/deleted,
        # NOT read-only `crontab -l` (`LIST`) or normal `CRON[pid]: (root) CMD ...`
        r"(?:crontab\[\d+\].*(?:REPLACE|DELETE|EDIT|BEGIN EDIT)|"
        r"crontab:\s+.*(?:installed|replaced|modified)|"
        r"(?:vi|vim|nano|emacs)\s+/etc/cron)",
        re.IGNORECASE,
    ),
}

# Max context payload sent to backend per incident (10KB)
MAX_CONTEXT_BYTES = 10 * 1024

# Max unread burst bytes scanned per watchdog event (256KB) so multi-chunk bursts
# (e.g. 50KB of PHP Deprecated followed by a PHP Fatal) never lose trailing errors
# while staying safely bounded inside the agent's 64MB cgroup ceiling.
MAX_BURST_SCAN_BYTES = 256 * 1024

# Brute-force detection: 5 failures from same IP in 60 seconds
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW = 60

# Security event cooldown: same event/IP won't re-fire for 15 minutes
SECURITY_COOLDOWN_SECONDS = 15 * 60

# Max tracked IPs for SSH brute-force (prevent memory leak)
MAX_TRACKED_IPS = 500

# Matches the trailing 'from <ip>' in sshd auth lines (e.g. 'from 1.2.3.4 port 5555' or 'from 1.2.3.4')
# Using findall + taking the rightmost valid IP defeats username log-injection spoofing
# like: sshd: Invalid user from 127.0.0.1 from 198.51.100.77
_AUTH_FROM_IP_RE = re.compile(r"\bfrom\s+([^\s]+)")
_ROUTINE_AUTH_SSH_NOISE_RE = re.compile(
    r"\bsshd\[\d+\]:\s+(?:error:\s+maximum authentication attempts exceeded|Disconnecting invalid user|Failed password|Invalid user)",
    re.IGNORECASE,
)
_SIG_NORM_RE = re.compile(r"\b\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*|\[\d{2,7}\]|\*\d+\b|\b\d{4,}\b")
_LOG_SIG_COOLDOWN_SECONDS = 120.0
_MAX_DISTINCT_SIGS_PER_FILE_60S = 5
_FILE_BURST_WINDOW_SECONDS = 60.0
_SYSTEMD_TRANSITION_RE = re.compile(
    r"\bsystemd\[\d+\]:\s+(?:Stopped|Stopping|Reloading|Restarting)\s+([A-Za-z0-9_.@-]+\.service)\b"
)
_SYSLOG_FATAL_STARTUP_RE = re.compile(
    r"(?:Failed with result|Main process exited|failed to start|Address already in use|"
    r"Permission denied|\[emerg\]|could not open error log|\bPANIC\b|\bFATAL\b)",
    re.IGNORECASE,
)
_DEDICATED_SYSLOG_DEDUP_WINDOW_SECONDS = 120.0
_SELF_AGENT_HTTP_PATH_RE = re.compile(
    r"/agent/(?:heartbeat|incident|metrics|commands/pending|ws)\b",
    re.IGNORECASE,
)
_ACCESS_LOG_FILENAME_RE = re.compile(r"(?:^|[._-])access\.log$", re.IGNORECASE)
_TRANSIENT_MAINTENANCE_LINE_RE = re.compile(
    r"(?:systemd-networkd-wait-online.*Timeout|apt-helper.*systemd-networkd-wait-online|"
    r"WARNING Memory overcommit must be enabled)",
    re.IGNORECASE,
)


def _is_access_log_path(filepath: str) -> bool:
    name = Path(filepath).name
    return bool(_ACCESS_LOG_FILENAME_RE.search(name))


def _scrub_sensitive_lines(text: str) -> str:
    """Redact sensitive values like passwords, tokens, DB URIs, and private keys."""
    if not text:
        return text
    return scrub_secrets(text, strip_ansi=False)


def _extract_ip_from_auth_line(line: str) -> Optional[str]:
    """Extract and validate the rightmost IPv4/IPv6 address from an sshd auth.log line."""
    candidates = _AUTH_FROM_IP_RE.findall(line)
    for token in reversed(candidates):
        cleaned = token.strip("[](),;").split("%", 1)[0]
        try:
            ipaddress.ip_address(cleaned)
            return cleaned
        except ValueError:
            continue
    return None


def _open_regular_nofollow_status(filepath: str) -> tuple[int, Optional[os.stat_result], str]:
    """Open a regular file without following symlinks and report failure reason."""
    if is_sensitive_log_path_denied(filepath):
        return -1, None, "sensitive"
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(filepath, open_flags)
        st = os.fstat(fd)
        if not stat_mod.S_ISREG(st.st_mode):
            os.close(fd)
            return -1, None, "not_regular"
        return fd, st, "ok"
    except PermissionError:
        return -1, None, "permission_denied"
    except FileNotFoundError:
        return -1, None, "not_found"
    except OSError:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        return -1, None, "error"


def _open_regular_nofollow(filepath: str) -> tuple[int, Optional[os.stat_result]]:
    """Open a regular file without following symlinks (prevents symlink/FIFO attacks)."""
    fd, st, _status = _open_regular_nofollow_status(filepath)
    return fd, st


class LogErrorPipeline:
    """
    Shared Phase-1 error classification & normalization pipeline for both flat log files
    (LogFileHandler) and modern workload streams (WorkloadLogReader).
    """

    def __init__(
        self,
        *,
        drain_miner: Optional[DrainTemplateMiner] = None,
        http_traffic_stats_getter=None,
        enqueue_fn=None,
        resolve_process_name=None,
    ) -> None:
        self.drain_miner = drain_miner or DrainTemplateMiner()
        self.http_traffic_stats_getter = http_traffic_stats_getter
        self.enqueue_fn = enqueue_fn
        self.resolve_process_name = resolve_process_name
        self.file_burst_windows: dict[str, deque[float]] = {}
        self.log_sig_cooldowns: dict[str, float] = {}
        self.app_impact_windows: dict[str, deque[float]] = {}
        self.app_impact_cooldowns: dict[str, Any] = {}
        self._lock = threading.RLock()

    def process_text(
        self,
        filepath: str,
        content_for_sieve: str,
        *,
        detected_at: Optional[datetime] = None,
        now_ts: Optional[float] = None,
        process_name_override: Optional[str] = None,
        raw_content_len: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Run sieve -> app_impact -> Drain template + grace suppression and enqueue incidents."""
        if not content_for_sieve or not content_for_sieve.strip():
            return []
        with self._lock:
            return self._process_text_locked(
                filepath,
                content_for_sieve,
                detected_at=detected_at,
                now_ts=now_ts,
                process_name_override=process_name_override,
                raw_content_len=raw_content_len,
            )

    def _process_text_locked(
        self,
        filepath: str,
        content_for_sieve: str,
        *,
        detected_at: Optional[datetime] = None,
        now_ts: Optional[float] = None,
        process_name_override: Optional[str] = None,
        raw_content_len: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        ts_dt = detected_at or datetime.now(tz.utc)
        now_val = time.monotonic() if now_ts is None else now_ts
        emitted: list[dict[str, Any]] = []

        sieve_result = run_sieve(content_for_sieve, filepath, ts_dt)

        # Drop nginx connection-refused errors caused solely by agent heartbeat/metrics retries
        if sieve_result.has_signal and "nginx" in filepath.lower():
            non_self_agent_lines = [
                ln for ln in sieve_result.filtered_lines
                if not (_SELF_AGENT_HTTP_PATH_RE.search(ln) and CONNECTION_FAILURE_PATTERN.search(ln))
            ]
            if not non_self_agent_lines:
                sieve_result.has_signal = False
                sieve_result.filtered_lines = []

        post_restart_ctx = get_post_restart_context()
        http_stats = None
        if self.http_traffic_stats_getter is not None:
            try:
                http_stats = self.http_traffic_stats_getter()
            except Exception:
                http_stats = None

        app_match, hold_app_blip = (
            evaluate_app_impact(
                sieve_result.filtered_lines,
                filepath,
                now_ts=now_val,
                pattern_windows=self.app_impact_windows,
                escalate_cooldowns=self.app_impact_cooldowns,
                drain_miner=self.drain_miner,
                http_traffic_stats=http_stats,
                post_restart_active=bool(post_restart_ctx),
            )
            if sieve_result.has_signal
            else (None, False)
        )

        def _attach_proc_and_emit(incident_dict: dict[str, Any]) -> None:
            if process_name_override:
                incident_dict["process_name"] = process_name_override
            elif self.resolve_process_name is not None:
                try:
                    proc_name = self.resolve_process_name(filepath)
                    if isinstance(proc_name, str) and proc_name:
                        incident_dict["process_name"] = proc_name
                except Exception:
                    pass
            emitted.append(incident_dict)
            if self.enqueue_fn is not None:
                self.enqueue_fn(incident_dict)

        if app_match is not None:
            scrubbed = _scrub_sensitive_lines("\n".join(sieve_result.filtered_lines))
            app_snap: dict[str, Any] = {
                "category": app_match.category,
                "failure_class": app_match.failure_class,
                "trigger_reason": app_match.trigger_reason,
                "count_in_window": app_match.count_in_window,
                "window_seconds": app_match.window_seconds,
                "template": app_match.template,
                "is_new_template": app_match.is_new_template,
            }
            if app_match.error_rate_pct is not None:
                app_snap["error_rate_pct"] = app_match.error_rate_pct
            snap_payload: dict[str, Any] = {"app_impact": app_snap}
            if post_restart_ctx is not None:
                snap_payload["post_restart_context"] = post_restart_ctx
            incident: dict[str, Any] = {
                "type": "log_error",
                "severity": app_match.severity,
                "description": f"{app_match.headline} detected in {sieve_result.log_source}",
                "log_context": scrubbed[-MAX_CONTEXT_BYTES:],
                "source_file": filepath,
                "is_security": False,
                "tta_detected_at": sieve_result.detected_at.isoformat(),
                "metrics_snapshot": snap_payload,
            }
            _attach_proc_and_emit(incident)
            return emitted

        if hold_app_blip:
            logger.debug("app_impact_isolated_blip_held", file=filepath)
            return emitted

        if sieve_result.has_signal and is_in_grace_window():
            has_transient_maint = any(
                CONNECTION_FAILURE_PATTERN.search(line or "")
                or _TRANSIENT_MAINTENANCE_LINE_RE.search(line or "")
                for line in sieve_result.filtered_lines
            )
            if has_transient_maint:
                non_conn_raw = "\n".join(
                    line for line in content_for_sieve.splitlines()
                    if not (
                        CONNECTION_FAILURE_PATTERN.search(line or "")
                        or _TRANSIENT_MAINTENANCE_LINE_RE.search(line or "")
                    )
                )
                re_sieved = run_sieve(non_conn_raw, filepath, ts_dt)
                if not re_sieved.has_signal:
                    record_noise_shield_event("upgrade_window_suppressed", 1)
                    logger.info(
                        "sieve_suppressed_restart_grace",
                        file=filepath,
                        last_restart_command=get_last_restart_command(),
                    )
                sieve_result = re_sieved

        if not sieve_result.has_signal:
            logger.debug(
                "sieve_halted",
                message=f"[SIEVE] No failure signal in {sieve_result.log_source}. Pipeline halted.",
                file=filepath,
            )
            return emitted

        sig_line = sieve_result.filtered_lines[-1] if sieve_result.filtered_lines else ""
        drain_res = self.drain_miner.add_log_message(sig_line, namespace=f"log:{filepath}")
        sig_template = (drain_res.template or _SIG_NORM_RE.sub("#", sig_line.strip()))[:160]
        sig_cluster = f"c{drain_res.cluster_id}" if drain_res.cluster_id > 0 else sig_template
        sig_key = f"{filepath}:{sig_cluster}"
        last_sig = self.log_sig_cooldowns.get(sig_key)

        is_os_emergency = bool(
            _IMMEDIATE_CRITICAL_LOG_RE.search("\n".join(sieve_result.filtered_lines))
            or sieve_result.detected_severity == "critical"
        )
        burst_dq = self.file_burst_windows.setdefault(filepath, deque())
        burst_cutoff = now_val - _FILE_BURST_WINDOW_SECONDS
        while burst_dq and burst_dq[0] < burst_cutoff:
            burst_dq.popleft()

        sig_allowed = last_sig is None or (now_val - last_sig) > _LOG_SIG_COOLDOWN_SECONDS
        burst_allowed = is_os_emergency or len(burst_dq) < _MAX_DISTINCT_SIGS_PER_FILE_60S

        if sig_allowed and burst_allowed:
            self.log_sig_cooldowns[sig_key] = now_val
            if not is_os_emergency:
                burst_dq.append(now_val)
            scrubbed = _scrub_sensitive_lines("\n".join(sieve_result.filtered_lines))
            snap_std: dict[str, Any] = {
                "log_pattern": {
                    "template": sig_template,
                    "is_new_template": drain_res.is_new_template,
                }
            }
            if post_restart_ctx is not None:
                snap_std["post_restart_context"] = post_restart_ctx
            incident = {
                "type": "log_error",
                "severity": sieve_result.detected_severity,
                "description": f"Failure signal detected in {sieve_result.log_source}",
                "log_context": scrubbed[-MAX_CONTEXT_BYTES:],
                "source_file": filepath,
                "is_security": False,
                "tta_detected_at": sieve_result.detected_at.isoformat(),
                "metrics_snapshot": snap_std,
            }
            if incident.get("severity") != "critical":
                verify_target = extract_transient_verify_target(
                    sieve_result.filtered_lines,
                    process_name_override or (
                        self.resolve_process_name(filepath) if self.resolve_process_name else None
                    ),
                )
                if verify_target is not None:
                    incident["_verify_transient"] = verify_target
            _attach_proc_and_emit(incident)

            # Bounded LRU cleanup inside LogErrorPipeline to cap memory under log storms
            if len(self.file_burst_windows) > 100:
                for k in [k for k, v in self.file_burst_windows.items() if not v or v[-1] < burst_cutoff]:
                    del self.file_burst_windows[k]
                if len(self.file_burst_windows) > 100:
                    oldest = sorted(self.file_burst_windows.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
                    for k, _ in oldest[: len(self.file_burst_windows) - 100]:
                        del self.file_burst_windows[k]
            if len(self.log_sig_cooldowns) > 200:
                expired_s = [k for k, v in self.log_sig_cooldowns.items() if (now_val - v) > _LOG_SIG_COOLDOWN_SECONDS]
                for k in expired_s:
                    del self.log_sig_cooldowns[k]
                if len(self.log_sig_cooldowns) > 200:
                    oldest_s = sorted(self.log_sig_cooldowns.items(), key=lambda item: item[1])
                    for k, _ in oldest_s[: len(self.log_sig_cooldowns) - 200]:
                        del self.log_sig_cooldowns[k]
        else:
            logger.debug("log_error_cooldown_active", file=filepath, burst_len=len(burst_dq))

        return emitted


class LogFileHandler(FileSystemEventHandler):
    """
    Watchdog event handler that tails log files on modification/rotation.
    Bridges events to asyncio via a provided Queue.
    """

    def __init__(
        self,
        log_files: list[str],
        event_queue: asyncio.Queue,
        loop: asyncio.AbstractEventLoop,
        resolve_process_name=None,
        trusted_ips_getter=None,
        security_runtime_enabled_getter=None,
        http_traffic_stats_getter=None,
        drain_miner: Optional[DrainTemplateMiner] = None,
        pipeline: Optional[LogErrorPipeline] = None,
    ) -> None:
        super().__init__()
        self._log_files = set(log_files)
        self._queue = event_queue
        self._loop = loop
        self._resolve_process_name = resolve_process_name
        self._trusted_ips_getter = trusted_ips_getter
        self._security_runtime_enabled_getter = security_runtime_enabled_getter
        self._http_traffic_stats_getter = http_traffic_stats_getter
        self._pipeline = pipeline or LogErrorPipeline(
            drain_miner=drain_miner,
            http_traffic_stats_getter=http_traffic_stats_getter,
            enqueue_fn=self._enqueue_incident,
            resolve_process_name=resolve_process_name,
        )
        if self._pipeline.enqueue_fn is None:
            self._pipeline.enqueue_fn = self._enqueue_incident
        if self._pipeline.resolve_process_name is None and resolve_process_name is not None:
            self._pipeline.resolve_process_name = resolve_process_name
        self._drain_miner = self._pipeline.drain_miner

        # Track file positions by inode for logrotate compatibility
        self._positions: dict[str, int] = {}
        self._inodes: dict[str, int] = {}

        # Brute-force tracking: {ip: [timestamps]}
        self._ssh_failures: dict[str, list[float]] = defaultdict(list)

        # Security event cooldown: {event_key: last_reported_timestamp}
        # Prevents the same security event or IP from firing more than once per 15 min
        self._security_cooldowns: dict[str, float] = {}

        # Alias pipeline tracking dicts so callers/tests inspecting handler state remain compatible
        self._file_burst_windows = self._pipeline.file_burst_windows
        self._log_sig_cooldowns = self._pipeline.log_sig_cooldowns
        self._app_impact_windows = self._pipeline.app_impact_windows
        self._app_impact_cooldowns = self._pipeline.app_impact_cooldowns

        watched_lower = [(p, p.lower()) for p in self._log_files]
        self._dedicated_service_paths: dict[str, list[str]] = {}
        self._dedicated_last_active: dict[str, float] = {}
        now_m = time.monotonic()
        for proc, markers in (
            ("redis-server", ("redis-server.log", "/redis/")),
            ("postgres", ("postgresql", "/postgresql/")),
            ("nginx", ("nginx/error.log",)),
        ):
            matched_paths = [orig for orig, low in watched_lower if any(m in low for m in markers)]
            if matched_paths:
                self._dedicated_service_paths[proc] = matched_paths
                self._dedicated_last_active[proc] = now_m
        self._dedicated_service_res: list[tuple[str, re.Pattern[str]]] = [
            (proc, re.compile(rf"\b{re.escape(proc)}(?:\[\d+\])?:", re.IGNORECASE))
            for proc in self._dedicated_service_paths
        ]
        self._dedicated_syslog_procs: tuple[str, ...] = tuple(self._dedicated_service_paths.keys())
        self._dedicated_syslog_re: Optional[re.Pattern[str]] = (
            re.compile(
                rf"\b(?:{'|'.join(re.escape(p) for p in self._dedicated_syslog_procs)})(?:\[\d+\])?:",
                re.IGNORECASE,
            )
            if self._dedicated_syslog_procs
            else None
        )

        # Initialize positions to end of file (don't replay old logs), safely via O_NOFOLLOW
        for f in log_files:
            fd, st = _open_regular_nofollow(f)
            if fd >= 0 and st is not None:
                self._positions[f] = st.st_size
                self._inodes[f] = st.st_ino
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _put_nowait_safe(self, incident: dict) -> None:
        try:
            self._queue.put_nowait(incident)
        except asyncio.QueueFull:
            logger.warning(
                "log_event_queue_full",
                action="dropping_log_event",
                source_file=incident.get("source_file"),
                event_type=incident.get("type"),
            )

    def _enqueue_incident(self, incident: dict) -> None:
        try:
            if hasattr(self._queue, "put_nowait"):
                self._loop.call_soon_threadsafe(self._put_nowait_safe, incident)
            else:
                asyncio.run_coroutine_threadsafe(self._queue.put(incident), self._loop)
        except RuntimeError:
            pass

    def _handle_path_event(self, filepath: str) -> None:
        if filepath not in self._log_files:
            return
        try:
            self._process_file(filepath)
        except Exception as e:
            logger.error("log_processing_error", file=filepath, error=str(e))

    def on_modified(self, event: FileSystemEvent) -> None:
        """Called by watchdog when a monitored file is modified."""
        if not event.is_directory:
            self._handle_path_event(str(event.src_path))

    def on_created(self, event: FileSystemEvent) -> None:
        """Handle logrotate create-new-file events immediately."""
        if not event.is_directory:
            self._handle_path_event(str(event.src_path))

    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle atomic rename/move into a watched log filename."""
        if not event.is_directory and hasattr(event, "dest_path"):
            self._handle_path_event(str(event.dest_path))

    def _process_file(self, filepath: str) -> None:
        """Read new content from a log file safely (O_NOFOLLOW) and check for patterns."""
        fd, st = _open_regular_nofollow(filepath)
        if fd < 0 or st is None:
            return

        new_content = ""
        try:
            current_inode = st.st_ino
            stored_inode = self._inodes.get(filepath)

            # Inode changed → file was rotated, start from beginning
            if stored_inode is not None and current_inode != stored_inode:
                logger.info("log_file_rotated", file=filepath)
                self._positions[filepath] = 0

            self._inodes[filepath] = current_inode

            pos = self._positions.get(filepath, 0)
            file_size = st.st_size

            # File was truncated (e.g., copytruncate rotation)
            if file_size < pos:
                pos = 0

            if file_size == pos:
                return  # No new content

            # Read up to MAX_BURST_SCAN_BYTES (256 KiB). If the unread delta is larger
            # than 256 KiB (e.g. massive log dump), tail the latest 256 KiB instead of
            # reading only the first 10 KiB and skipping trailing fatal errors.
            delta = file_size - pos
            if delta > MAX_BURST_SCAN_BYTES:
                read_offset = file_size - MAX_BURST_SCAN_BYTES
                read_size = MAX_BURST_SCAN_BYTES
            else:
                read_offset = pos
                read_size = delta

            os.lseek(fd, read_offset, os.SEEK_SET)
            raw_bytes = os.read(fd, read_size)
            actual_read = len(raw_bytes)

            # Page Cache Evasion: evict ONLY the read slice (O(chunk), not O(file_size))
            fadvise = getattr(os, "posix_fadvise", None)
            fadv_dontneed = getattr(os, "POSIX_FADV_DONTNEED", None)
            if actual_read > 0 and fadvise is not None and fadv_dontneed is not None:
                try:
                    fadvise(fd, read_offset, actual_read, fadv_dontneed)
                except OSError:
                    pass

            self._positions[filepath] = read_offset + actual_read
            new_content = raw_bytes.decode("utf-8", errors="replace")
        except OSError:
            return
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

        if not new_content.strip():
            return

        now_mono_delta = time.monotonic()
        for proc, matched_paths in self._dedicated_service_paths.items():
            if filepath in matched_paths:
                self._dedicated_last_active[proc] = now_mono_delta

        # --- Track systemd unit restarts & deduplicate syslog vs dedicated logs ---
        is_syslog = filepath.endswith(("syslog", "messages"))
        if is_syslog:
            for ln in new_content.splitlines():
                unit_m = _SYSTEMD_TRANSITION_RE.search(ln)
                if unit_m:
                    record_service_restart(unit_m.group(1))

        # --- Run sieve filter before sending to backend ---
        detected_at = datetime.now(tz.utc)  # Set FIRST, before any processing
        runtime_sec_active = (
            self._security_runtime_enabled_getter is not None
            and bool(self._security_runtime_enabled_getter())
        )
        content_for_sieve = new_content
        if is_syslog and self._dedicated_service_res:
            active_res = [
                pat
                for proc, pat in self._dedicated_service_res
                if (now_mono_delta - self._dedicated_last_active.get(proc, 0.0)) <= _DEDICATED_SYSLOG_DEDUP_WINDOW_SECONDS
            ]
            if active_res:
                content_for_sieve = "\n".join(
                    ln
                    for ln in content_for_sieve.splitlines()
                    if _SYSLOG_FATAL_STARTUP_RE.search(ln) or not any(pat.search(ln) for pat in active_res)
                )
        if runtime_sec_active and filepath.endswith(("auth.log", "secure")):
            orig_auth_lines = content_for_sieve.splitlines()
            kept_auth_lines = [ln for ln in orig_auth_lines if not _ROUTINE_AUTH_SSH_NOISE_RE.search(ln)]
            dropped_auth = len(orig_auth_lines) - len(kept_auth_lines)
            if dropped_auth > 0:
                record_noise_shield_event("ssh_preauth_noise", 1)
            content_for_sieve = "\n".join(kept_auth_lines)

        self._pipeline.enqueue_fn = self._enqueue_incident
        self._pipeline.process_text(
            filepath,
            content_for_sieve,
            detected_at=detected_at,
            now_ts=time.monotonic(),
        )

        # Check for security events (bypass log_error cooldown, apply per-event/IP security cooldown)
        self._check_security_events(filepath, new_content)

    def _is_security_on_cooldown(self, event_key: str) -> bool:
        """Check if a security event is on cooldown (reported within last 15 min)."""
        last_reported = self._security_cooldowns.get(event_key)
        if last_reported is None:
            return False
        return (time.monotonic() - last_reported) < SECURITY_COOLDOWN_SECONDS

    def _mark_security_reported(self, event_key: str) -> None:
        """Mark a security event as reported (starts cooldown)."""
        now = time.monotonic()
        self._security_cooldowns[event_key] = now
        # Periodic cleanup: remove expired cooldown entries to prevent memory leak
        if len(self._security_cooldowns) > 100:
            expired = [
                k for k, v in self._security_cooldowns.items()
                if (now - v) >= SECURITY_COOLDOWN_SECONDS
            ]
            for k in expired:
                del self._security_cooldowns[k]

    def _cleanup_ssh_tracking(self) -> None:
        """Prevent unbounded memory growth in SSH failure tracking."""
        if len(self._ssh_failures) > MAX_TRACKED_IPS:
            sorted_ips = sorted(
                self._ssh_failures.items(),
                key=lambda x: max(x[1]) if x[1] else 0,
            )
            to_remove = len(sorted_ips) // 2
            for ip, _ in sorted_ips[:to_remove]:
                del self._ssh_failures[ip]
            logger.info("ssh_tracking_cleanup", removed=to_remove)

    def _is_trusted_ip(self, raw_ip: str) -> bool:
        getter = self._trusted_ips_getter
        if getter is None:
            return False
        try:
            raw_list = getter() or ()
        except Exception:
            return False
        try:
            ip_obj = ipaddress.ip_address(raw_ip.strip().strip("[]"))
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                ip_obj = ip_obj.ipv4_mapped
        except ValueError:
            return False
        for item in raw_list:
            if not isinstance(item, str) or not item.strip():
                continue
            try:
                net = ipaddress.ip_network(item.strip(), strict=False)
                if net.prefixlen == 0 or net.is_unspecified or net.is_multicast:
                    continue
                if ip_obj in net:
                    return True
            except ValueError:
                continue
        return False

    def _check_security_events(self, filepath: str, content: str) -> None:
        """
        Check for security-critical events.
        Uses per-event/per-IP cooldown to prevent alert flooding while
        still ensuring genuine threats are reported.
        """
        now = time.monotonic()
        ssh_lines_by_ip: dict[str, list[str]] = defaultdict(list)

        for line in content.splitlines():
            if is_self_agent_log_line(line):
                continue
            # Brute-force SSH detection (disabled when runtime security monitor is active to prevent duplicates)
            runtime_sec_active = (
                self._security_runtime_enabled_getter is not None
                and bool(self._security_runtime_enabled_getter())
            )
            if not runtime_sec_active and SECURITY_PATTERNS["brute_force_ssh"].search(line):
                ip = _extract_ip_from_auth_line(line)
                if ip and not self._is_trusted_ip(ip):
                    event_key = f"brute_force_ssh:{ip}"
                    if not self._is_security_on_cooldown(event_key):
                        recent = [
                            t for t in self._ssh_failures[ip]
                            if (now - t) < BRUTE_FORCE_WINDOW
                        ]
                        recent.append(now)
                        self._ssh_failures[ip] = recent
                        if len(ssh_lines_by_ip[ip]) < 20:
                            ssh_lines_by_ip[ip].append(line)

                        if len(recent) >= BRUTE_FORCE_THRESHOLD:
                            scrubbed = _scrub_sensitive_lines("\n".join(ssh_lines_by_ip[ip]))
                            incident = {
                                "type": "security",
                                "severity": "security",
                                "description": (
                                    f"Brute-force SSH detected: {len(recent)} "
                                    f"failed attempts from {ip} in {BRUTE_FORCE_WINDOW}s"
                                ),
                                "log_context": scrubbed[-MAX_CONTEXT_BYTES:],
                                "source_file": filepath,
                                "is_security": True,
                            }
                            self._enqueue_incident(incident)
                            self._ssh_failures[ip] = []
                            self._mark_security_reported(event_key)

                    self._cleanup_ssh_tracking()

            # User creation detection (with cooldown; skip routine apt/dpkg package installs)
            if not is_package_maintenance_active() and SECURITY_PATTERNS["user_creation"].search(line):
                event_key = f"user_creation:{filepath}"
                if not self._is_security_on_cooldown(event_key):
                    incident = {
                        "type": "security",
                        "severity": "security",
                        "description": f"New user creation detected in {filepath}",
                        "log_context": _scrub_sensitive_lines(line),
                        "source_file": filepath,
                        "is_security": True,
                    }
                    self._enqueue_incident(incident)
                    self._mark_security_reported(event_key)

            # Cron modification detection (with cooldown)
            if SECURITY_PATTERNS["cron_modification"].search(line):
                event_key = f"cron_modification:{filepath}"
                if not self._is_security_on_cooldown(event_key):
                    incident = {
                        "type": "security",
                        "severity": "security",
                        "description": f"Cron modification detected in {filepath}",
                        "log_context": _scrub_sensitive_lines(line),
                        "source_file": filepath,
                        "is_security": True,
                    }
                    self._enqueue_incident(incident)
                    self._mark_security_reported(event_key)
                else:
                    logger.debug(
                        "security_event_cooldown",
                        event_key=event_key,
                        file=filepath,
                    )


def start_log_watcher(
    log_files: list[str],
    event_queue: asyncio.Queue,
    loop: asyncio.AbstractEventLoop,
    resolve_process_name=None,
    trusted_ips_getter=None,
    security_runtime_enabled_getter=None,
    http_traffic_stats_getter=None,
    drain_miner: Optional[DrainTemplateMiner] = None,
    pipeline: Optional[LogErrorPipeline] = None,
) -> Optional[Any]:
    """
    Start the watchdog Observer to monitor log files.

    Args:
        log_files: list of absolute paths to log files
        event_queue: asyncio.Queue to bridge events to the async world
        loop: the running asyncio event loop

    Returns:
        The Observer instance (call .stop() to shut down), or None if no files to watch.
    """
    # Filter to only existing regular non-sensitive files while tracking permission gaps
    skip_access_logs = (
        True
        if security_runtime_enabled_getter is None
        else bool(security_runtime_enabled_getter())
    )
    existing = []
    permission_denied = []
    missing = []
    for f in log_files:
        if skip_access_logs and _is_access_log_path(f):
            continue
        fd, _st, open_status = _open_regular_nofollow_status(f)
        if fd >= 0:
            existing.append(f)
            try:
                os.close(fd)
            except OSError:
                pass
        elif open_status == "permission_denied":
            permission_denied.append(f)
        elif open_status == "not_found":
            missing.append(f)

    if permission_denied:
        logger.warning(
            "log_files_permission_denied",
            paths=permission_denied,
            hint="Ensure logxal user belongs to 'adm' group (sudo usermod -aG adm logxal)",
        )

    if not existing:
        logger.info(
            "no_log_files_to_watch",
            configured=len(log_files),
            permission_denied_count=len(permission_denied),
            missing_count=len(missing),
        )
        return None

    handler = LogFileHandler(
        existing,
        event_queue,
        loop,
        resolve_process_name=resolve_process_name,
        trusted_ips_getter=trusted_ips_getter,
        security_runtime_enabled_getter=security_runtime_enabled_getter,
        http_traffic_stats_getter=http_traffic_stats_getter,
        drain_miner=drain_miner,
        pipeline=pipeline,
    )
    # Watch the parent directories (watchdog monitors directories, not files)
    watched_dirs = list(dict.fromkeys(str(Path(filepath).parent) for filepath in existing))

    def _bind_and_start(obs) -> None:
        for parent in watched_dirs:
            obs.schedule(handler, parent, recursive=False)
        obs.daemon = True
        obs.start()

    observer = Observer()
    try:
        _bind_and_start(observer)
    except OSError as exc:
        try:
            observer.stop()
        except Exception:
            pass
        logger.warning(
            "inotify_watch_limit_exceeded",
            error=str(exc),
            fallback="PollingObserver",
            directories=watched_dirs,
        )
        from watchdog.observers.polling import PollingObserver

        observer = PollingObserver(timeout=5.0)
        try:
            _bind_and_start(observer)
        except OSError as fallback_exc:
            try:
                observer.stop()
            except Exception:
                pass
            logger.error(
                "log_watcher_start_failed",
                error=str(fallback_exc),
                directories=watched_dirs,
            )
            return None

    logger.info(
        "log_watcher_started",
        files=existing,
        directories=watched_dirs,
    )

    return observer
