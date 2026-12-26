"""
Logxal Agent — Phase 2 Runtime Attack & Behavioral Detection Engine

Self-contained, read-only, pure-Python behavioral security monitor (`SecurityRuntimeMonitor`)
with zero subprocess or shell execution. Implements 5 high-signal detectors:
1. `security_suspicious_exec` — temp/memfd/deleted executables & reverse-shell/dropper patterns
2. `security_persistence_tamper` — authorized_keys, sudoers, systemd, cron file integrity diffing
3. `security_ssh_bruteforce` — incremental auth log sliding window + compromise-after-bruteforce
4. `security_web_attack` — incremental web access log 401/403/404 recon & exploit probe bursts
5. `security_c2_network` — new unexpected public listeners & external C2 outbound sockets
"""

from __future__ import annotations

import asyncio
import glob
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import stat
import threading
import time
from collections import OrderedDict, deque
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import unquote

import psutil

from utils.auth_journal_reader import JournaldAuthReader
from utils.dedup import DedupTracker
from utils.logger import get_logger
from utils.net_socket_reader import normalize_socket_endpoint, read_net_pid_map
from utils.redactor import scrub_secrets
from utils.restart_grace import is_package_maintenance_active

logger = get_logger("collectors.security_runtime")

_COVERAGE_LOCK = threading.Lock()
_LATEST_RUNTIME_COVERAGE: dict[str, Any] | None = None


def get_runtime_security_coverage() -> dict[str, Any] | None:
    """Return the latest thread-safe runtime security coverage telemetry snapshot."""
    with _COVERAGE_LOCK:
        return dict(_LATEST_RUNTIME_COVERAGE) if isinstance(_LATEST_RUNTIME_COVERAGE, dict) else None


def _publish_runtime_security_coverage(coverage: dict[str, Any]) -> None:
    global _LATEST_RUNTIME_COVERAGE
    with _COVERAGE_LOCK:
        _LATEST_RUNTIME_COVERAGE = dict(coverage)

TICK_INTERVAL_SECONDS = 30.0
MAX_LOG_DELTA_BYTES = 256 * 1024  # 256 KiB per file per tick
MAX_PERSISTENCE_FILE_BYTES = 64 * 1024  # 64 KiB cap
MAX_TRACKED_IPS = 2000

SSH_WINDOW_SECONDS = 300
SSH_WARN_THRESHOLD = 15
SSH_CRIT_THRESHOLD = 40
SSH_COMPROMISE_PRIOR_FAILS = 5

WEB_WINDOW_SECONDS = 120
WEB_RECON_THRESHOLD = 40
WEB_EXPLOIT_THRESHOLD = 5
MAX_WEB_LOG_FILES = 16

AUTH_LOG_CANDIDATES: tuple[str, ...] = (
    "/var/log/auth.log",
    "/var/log/secure",
)
WEB_ACCESS_LOG_CANDIDATES: tuple[str, ...] = (
    "/var/log/nginx/access.log",
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
    "/var/log/caddy/access.log",
)

# Default root paths (injectable in constructor for unit tests).
DEFAULT_HOME_ROOT = "/home"
DEFAULT_ROOT_AUTH_KEYS = "/root/.ssh/authorized_keys"
DEFAULT_ETC_CRONTAB = "/etc/crontab"
DEFAULT_ETC_CRON_D = "/etc/cron.d"
DEFAULT_SPOOL_CRON = "/var/spool/cron/crontabs"
DEFAULT_ETC_SUDOERS = "/etc/sudoers"
DEFAULT_ETC_SUDOERS_D = "/etc/sudoers.d"
DEFAULT_SYSTEMD_DIR = "/etc/systemd/system"

_TEMP_EXEC_PREFIXES: tuple[str, ...] = (
    "/tmp/",  # nosec B108  # noqa: S108
    "/var/tmp/",  # nosec B108  # noqa: S108
    "/dev/shm/",  # nosec B108  # noqa: S108
    "/run/shm/",
    "memfd:",
)
_SYSTEM_PACKAGE_BIN_PREFIXES: tuple[str, ...] = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
)
_DEV_TEMP_EXEC_PREFIXES: tuple[str, ...] = (
    "/tmp/go-build",  # nosec B108  # noqa: S108
    "/tmp/ansible-tmp-",  # nosec B108  # noqa: S108
    "/tmp/_MEI",  # nosec B108  # noqa: S108
    "/tmp/.mount_",  # nosec B108  # noqa: S108
    "/var/lib/dpkg/tmp.ci/",
)

_C2_HIGH_RISK_PORTS = frozenset({4444, 1337, 6667, 3333, 14444, 5555, 9001})
_SHELL_INTERPRETERS = frozenset({"sh", "bash", "dash", "zsh", "nc", "ncat", "netcat", "socat"})

_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "reverse_shell_bash_i",
        re.compile(
            r"\b(?:ba|da|z)?sh\s+-[a-zA-Z]*i\b[^\n]{0,160}"
            r"(?:>&|/dev/(?:tcp|udp)/|\|\s*(?:nc|ncat|netcat|socat)|0<&1|1>&2)"
        ),
    ),
    ("dev_tcp_socket", re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+")),
    ("netcat_exec", re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,160}\s-(?:e|c)\s")),
    ("mkfifo_tmp", re.compile(r"\bmkfifo\s+/tmp/")),
    (
        "interpreter_reverse_shell",
        re.compile(
            r"\b(?:python[23]?|perl|php|ruby)\b[^\n]{0,80}\s-(?:[a-zA-Z]*[cer])\s*(?:[\"']|\S+\s+)[^\n]{0,320}"
            r"(?:socket\.|IO::Socket|fsockopen|TCPSocket|pty\.spawn|/bin/(?:ba)?sh)"
        ),
    ),
    (
        "curl_wget_pipe_shell",
        re.compile(r"\b(?:curl|wget)\b[^\n|]{1,240}\|\s*(?:sudo\s+)?(?:env\s+)?(?:ba|da|z)?sh\b"),
    ),
)

_SSH_IP_RE = re.compile(
    r"(?:\bfrom\s+|rhost=)[\[\s'\"]*([0-9a-fA-F:.]{3,45})[\]\s'\"]*"
)
_SSH_FAILED_USER_RE = re.compile(
    r"(?:Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?|Invalid\s+user\s+|user=)([A-Za-z0-9._@-]{1,64})"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+([A-Za-z0-9._@-]{1,64})\s+from\s+"
)
_SSH_FAIL_INDICATORS = (
    "Failed password",
    "Failed publickey",
    "Invalid user",
    "authentication failure",
    "Maximum authentication attempts exceeded",
)

_ACCESS_LOG_CLF_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:[A-Z]+\s+)?([^\s"]+)[^"]*"\s+(\d{3})(?:\s+(\d+|-))?\b'
)
_DEPLOY_GRACE_PATH = "/run/logxal-agent-deploy-grace.json"

_WEB_EXPLOIT_MARKERS: tuple[str, ...] = (
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/actuator/env",
    "/cgi-bin/",
    "../",
    "..\\",
    "${jndi:",
    "union select",
    "/etc/passwd",
)

_PUBLIC_BIND_ADDRS = frozenset({"0.0.0.0", "::", "::0", "*"})  # nosec B104  # noqa: S104
_SCRIPT_INTERPRETER_BASES = frozenset({"sh", "bash", "dash", "zsh", "python", "python2", "python3", "perl", "php", "ruby"})


def _is_public_bind_addr(raw_ip: str | None) -> bool:
    """Return True if bound to a wildcard address OR a globally routable interface IP (`AG-09`)."""
    if not raw_ip:
        return False
    if raw_ip in _PUBLIC_BIND_ADDRS:
        return True
    ip_obj = _parse_ip(raw_ip)
    if ip_obj is None:
        return False
    return bool(
        ip_obj.is_global
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_unspecified
    )


def _read_proc_starttime(pid: int | None) -> str | None:
    """Read kernel boot-relative starttime (field 22) from world-readable `/proc/<pid>/stat` (`AG-33`)."""
    if not pid or pid <= 0:
        return None
    try:
        with open(f"/proc/{int(pid)}/stat", "r", encoding="utf-8", errors="replace") as fh:
            raw = fh.read(4096)
        rparen = raw.rfind(")")
        if rparen == -1:
            return None
        tail_fields = raw[rparen + 1 :].split()
        # Fields after `pid (comm)`: [0]=state (field 3) ... [19]=starttime (field 22)
        if len(tail_fields) <= 19:
            return None
        st = tail_fields[19].strip()
        if st.isdigit() and 1 <= len(st) <= 32:
            return st
    except (OSError, ValueError):
        return None
    return None


def _extract_cmd_exec_candidates(raw_cmd: list[Any]) -> list[str]:
    """Extract normalized argv[0] (and interpreter script path) when /proc/<pid>/exe is unreadable (`AG-09`)."""
    if not raw_cmd:
        return []
    out: list[str] = []
    arg0 = str(raw_cmd[0] or "").strip()
    if arg0:
        out.append(arg0)
        base = posixpath.basename(arg0.split()[0])
        if base in _SCRIPT_INTERPRETER_BASES or re.match(r"^python3(?:\.\d+)?$", base):
            for tok in raw_cmd[1:5]:
                s = str(tok or "").strip()
                if not s or s.startswith("-"):
                    continue
                out.append(s)
                break
    return out


def _open_regular_nofollow(path: str) -> tuple[int, os.stat_result | None]:
    """Open an existing regular file safely without following symlinks."""
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError:
        return -1, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            return -1, None
        return fd, st
    except OSError:
        try:
            os.close(fd)
        except OSError:
            pass
        return -1, None


def _parse_trusted_networks(
    raw_list: list[str] | tuple[str, ...] | None,
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse trusted IPs/CIDRs safely using ipaddress.ip_network(..., strict=False).
    Rejects wildcard /0 prefixes (e.g. 0.0.0.0/0, ::/0), unspecified, and multicast ranges.
    """
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in raw_list or ():
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned:
            continue
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
        except ValueError:
            continue
        if net.prefixlen == 0 or net.is_unspecified or net.is_multicast:
            continue
        nets.append(net)
    return nets


def _strip_ip_port(raw_ip: str | None) -> str:
    """Extract raw IP address from IP, [IPv6]:port, or IPv4:port without mangling bare IPv6."""
    if not raw_ip or not isinstance(raw_ip, str):
        return ""
    s = raw_ip.strip()
    if s.startswith("["):
        end_bracket = s.find("]")
        if end_bracket != -1:
            return s[1:end_bracket]
        return s.strip("[]")
    # IPv4:port contains exactly one ':'
    if s.count(":") == 1 and "." in s:
        return s.split(":", 1)[0]
    return s


def _normalize_exe_path(exe: str) -> tuple[str, bool, bool]:
    """Return `(normalized_path, is_memfd, is_deleted)` cleanly preventing `..` traversal bypasses."""
    raw = (exe or "").strip()
    if not raw:
        return "", False, False
    is_memfd = raw.startswith("memfd:")
    if is_memfd:
        return raw, True, "(deleted)" in raw
    is_deleted = raw.endswith(" (deleted)") or "(deleted)" in raw
    clean_path = raw[:-10] if raw.endswith(" (deleted)") else raw
    clean_path = posixpath.normpath(clean_path) if clean_path.startswith("/") else clean_path
    return clean_path, False, is_deleted


def _parse_ip(raw_ip: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = _strip_ip_port(raw_ip)
    if not cleaned:
        return None
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1) so loopback/external checks hold on dual-stack hosts.
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        return None


def _is_ignored_ip(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None,
    trusted_nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
) -> bool:
    if ip_obj is None:
        return True
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    return any(ip_obj in net for net in trusted_nets)


def _is_external_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
    if ip_obj is None:
        return False
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _extract_web_log_entry_with_size(line: str) -> tuple[str, str, int, int | None] | None:
    """Parse CLF/Combined or Caddy JSON access log line into (ip, target_path, status_code, body_bytes)."""
    s = line.lstrip()
    if not s:
        return None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None
        raw_req = obj.get("request")
        req = raw_req if isinstance(raw_req, dict) else {}
        raw_ip = _strip_ip_port(
            str(
                obj.get("remote_ip")
                or obj.get("client_ip")
                or req.get("remote_ip")
                or req.get("client_ip")
                or ""
            )
        )
        raw_uri = str(req.get("uri") or obj.get("uri") or obj.get("path") or "/")
        try:
            status = int(obj.get("status", 0))
        except (TypeError, ValueError):
            return None
        if not raw_ip or status <= 0:
            return None
        raw_size = obj.get("size")
        size_val = int(raw_size) if isinstance(raw_size, int) and raw_size >= 0 else None
        return raw_ip, raw_uri, status, size_val

    match = _ACCESS_LOG_CLF_RE.match(s)
    if not match:
        return None
    raw_ip, raw_uri, status_str, size_str = match.group(1), match.group(2), match.group(3), match.group(4)
    size_val = int(size_str) if (size_str and size_str.isdigit()) else None
    return raw_ip, raw_uri, int(status_str), size_val


def _extract_web_log_entry(line: str) -> tuple[str, str, int] | None:
    """Parse CLF/Combined or Caddy JSON access log line into (ip, target_path, status_code)."""
    parsed = _extract_web_log_entry_with_size(line)
    if parsed is None:
        return None
    return parsed[0], parsed[1], parsed[2]


def _is_exploit_probe_path(raw_uri: str) -> bool:
    lowered_raw = raw_uri.lower()
    decoded_once = unquote(raw_uri)
    decoded_twice = unquote(decoded_once).lower().replace("+", " ")
    decoded_once_l = decoded_once.lower().replace("+", " ")
    for marker in _WEB_EXPLOIT_MARKERS:
        if marker in lowered_raw or marker in decoded_once_l or marker in decoded_twice:
            return True
    return False


class SecurityRuntimeMonitor:
    """
    Pure-Python read-only behavioral security detector orchestrator.

    Tracks state cleanly across 30s ticks:
    - Integrity baseline for persistence files (`sha256_12`, `mtime_ns`, `size`)
    - Inode + byte-offset cursors for auth logs & web access logs (max 256KB/tick)
    - Bounded sliding-window IP tables (<= 2,000 tracked IPs with LRU/TTL eviction)
    - Public listener baseline for `security_c2_network`
    - Entity-scoped cooldown suppression via `utils/dedup.py` `DedupTracker`
    """

    def __init__(
        self,
        *,
        config_obj: Any = None,
        dedup_tracker: DedupTracker | None = None,
        auth_log_paths: list[str] | tuple[str, ...] | None = None,
        web_log_paths: list[str] | tuple[str, ...] | None = None,
        persistence_roots: dict[str, str] | None = None,
        trusted_processes: list[str] | tuple[str, ...] | None = None,
        seek_to_end_on_init: bool = True,
        time_fn: Callable[[], float] | None = None,
        journal_auth_reader: Callable[[], tuple[str, dict[str, Any]] | str] | None = None,
    ) -> None:
        self._config = config_obj
        self._dedup = dedup_tracker if dedup_tracker is not None else DedupTracker()
        self._time = time_fn or time.monotonic
        self._seek_to_end_on_init = seek_to_end_on_init
        self._self_pid = os.getpid()
        self._euid = os.geteuid() if hasattr(os, "geteuid") else 0
        self._journal_auth_reader = journal_auth_reader

        self._auth_log_paths_override = list(auth_log_paths) if auth_log_paths is not None else None
        self._web_log_paths_override = list(web_log_paths) if web_log_paths is not None else None
        self._trusted_processes_override = (
            [p.strip() for p in trusted_processes if isinstance(p, str) and p.strip()]
            if trusted_processes is not None
            else None
        )

        roots = persistence_roots or {}
        self._home_root = roots.get("home_root", DEFAULT_HOME_ROOT)
        self._root_auth_keys = roots.get("root_auth_keys", DEFAULT_ROOT_AUTH_KEYS)
        self._etc_crontab = roots.get("etc_crontab", DEFAULT_ETC_CRONTAB)
        self._etc_cron_d = roots.get("etc_cron_d", DEFAULT_ETC_CRON_D)
        self._spool_cron = roots.get("spool_cron", DEFAULT_SPOOL_CRON)
        self._etc_sudoers = roots.get("etc_sudoers", DEFAULT_ETC_SUDOERS)
        self._etc_sudoers_d = roots.get("etc_sudoers_d", DEFAULT_ETC_SUDOERS_D)
        self._systemd_dir = roots.get("systemd_dir", DEFAULT_SYSTEMD_DIR)

        self._detector_coverage: dict[str, dict[str, Any]] = {
            "suspicious_exec": {"status": "full", "unreadable_count": 0},
            "persistence_tamper": {"status": "full", "unreadable_count": 0},
            "ssh_bruteforce": {"status": "unavailable", "source": "none", "unreadable_count": 0},
            "web_attack": {"status": "unavailable", "unreadable_count": 0},
            "c2_network": {"status": "full", "unreadable_count": 0},
        }

        # Log cursors: path -> (inode, offset)
        self._log_cursors: dict[str, tuple[int, int]] = {}

        # Bounded sliding windows: ip -> OrderedDict value with timestamps/events
        self._ssh_failures: OrderedDict[str, deque[tuple[float, str | None]]] = OrderedDict()
        self._web_events: OrderedDict[str, deque[tuple[float, int, str, bool, int | None]]] = OrderedDict()
        self._noise_shield_counts: dict[str, int] = {"web_404_scan": 0}

        # Persistence baseline: path -> (sha256_12, mtime_ns, size, tier_severity)
        self._persistence_baseline: dict[str, tuple[str, int, int, str]] = {}
        self._build_persistence_baseline()

        # Public listening port baseline
        self._listener_ports_baseline: set[int] = self._sample_public_listener_ports()

        if self._seek_to_end_on_init:
            self._init_log_cursors()
            if self._journal_auth_reader is not None and not self._resolve_auth_log_paths():
                try:
                    self._call_journal_auth_reader(prime_only=True)
                except Exception:
                    pass
        self._update_ssh_initial_coverage()
        _publish_runtime_security_coverage(self.get_coverage_status())

    # ─── Config helpers ────────────────────────────────────────────────────────

    def get_noise_shield_counts(self) -> dict[str, int]:
        """Return copy of locally filtered low-risk noise counts (e.g. 100%-404 bot scans)."""
        return dict(self._noise_shield_counts)

    def _get_trusted_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        raw = getattr(self._config, "security_trusted_ips", None) if self._config is not None else None
        return _parse_trusted_networks(raw)

    def _get_trusted_processes(self) -> list[str]:
        if self._trusted_processes_override is not None:
            return self._trusted_processes_override
        raw = getattr(self._config, "security_trusted_processes", None) if self._config is not None else None
        if isinstance(raw, list):
            return [str(x).strip() for x in raw if isinstance(x, str) and x.strip()]
        return []

    def _is_trusted_process(self, comm: str, exe: str) -> bool:
        norm_exe, _is_memfd, _is_del = _normalize_exe_path(exe)
        for rule in self._get_trusted_processes():
            if rule.endswith("*"):
                prefix = rule[:-1]
                if norm_exe.startswith(prefix) or exe.startswith(prefix) or comm.startswith(prefix):
                    return True
            elif "/" in rule:
                norm_rule = posixpath.normpath(rule)
                if norm_exe == norm_rule or norm_exe.startswith(norm_rule.rstrip("/") + "/"):
                    return True
            else:
                if comm == rule or os.path.basename(norm_exe or exe) == rule:
                    return True
        return False

    # ─── Cooldown helper ───────────────────────────────────────────────────────

    _DETECTOR_COOLDOWNS: dict[str, float] = {
        "suspicious_exec": 600.0,
        "persistence_tamper": 900.0,
        "ssh_bruteforce": 600.0,
        "web_attack": 300.0,
        "c2_network": 300.0,
    }

    def _allow_emit(self, entity_key: str, tag: str, *, ttl_seconds: float | None = None) -> bool:
        full_key = f"{entity_key}:{tag}"
        if ttl_seconds is None:
            prefix = entity_key.split(":", 2)[1] if entity_key.startswith("sec:") else ""
            ttl_map = {
                "exec": 600.0,
                "persist": 900.0,
                "ssh": 600.0,
                "web": 300.0,
                "c2": 300.0,
            }
            ttl_seconds = ttl_map.get(prefix, 600.0)
        if self._dedup.is_security_on_cooldown(full_key, ttl_seconds=ttl_seconds):
            return False
        self._dedup.mark_security_reported(full_key, ttl_seconds=ttl_seconds)
        return True

    # ─── Incremental bounded log cursor ────────────────────────────────────────

    def _resolve_auth_log_paths(self) -> list[str]:
        if self._auth_log_paths_override is not None:
            return [p for p in self._auth_log_paths_override if os.path.isfile(p)]
        return [p for p in AUTH_LOG_CANDIDATES if os.path.isfile(p)]

    def _resolve_web_log_paths(self) -> list[str]:
        if self._web_log_paths_override is not None:
            return [p for p in self._web_log_paths_override if os.path.isfile(p)][:MAX_WEB_LOG_FILES]
        candidates: list[str] = []
        if self._config is not None:
            for p in getattr(self._config, "monitored_log_files", []) or []:
                if isinstance(p, str) and "access" in os.path.basename(p).lower():
                    candidates.append(p)
        candidates.extend(WEB_ACCESS_LOG_CANDIDATES)
        for pattern in (
            "/var/log/nginx/*access*.log",
            "/var/log/apache2/*access*.log",
            "/var/log/caddy/*.log",
        ):
            try:
                candidates.extend(sorted(glob.glob(pattern)))
            except OSError:
                continue
        found: list[str] = []
        seen_real: set[str] = set()
        for path in candidates:
            if not os.path.isfile(path):
                continue
            try:
                rp = os.path.realpath(path)
            except OSError:
                rp = path
            if rp in seen_real:
                continue
            seen_real.add(rp)
            found.append(path)
            if len(found) >= MAX_WEB_LOG_FILES:
                break
        return found

    def _init_log_cursors(self) -> None:
        for path in [*self._resolve_auth_log_paths(), *self._resolve_web_log_paths()]:
            fd, st = _open_regular_nofollow(path)
            if fd >= 0 and st is not None:
                self._log_cursors[path] = (st.st_ino, st.st_size)
                try:
                    os.close(fd)
                except OSError:
                    pass

    def _read_log_delta(self, path: str, *, max_bytes: int = MAX_LOG_DELTA_BYTES) -> str:
        """Read newly appended lines safely via O_NOFOLLOW + inode/offset tracking."""
        fd, st = _open_regular_nofollow(path)
        if fd < 0 or st is None:
            return ""
        try:
            ino = st.st_ino
            size = st.st_size
            prev = self._log_cursors.get(path)
            if prev is None:
                offset = 0
            else:
                prev_ino, prev_offset = prev
                # Reset offset on file rotation (inode change) or copytruncate (size < prev_offset).
                offset = 0 if (prev_ino != ino or size < prev_offset) else prev_offset

            if size <= offset:
                self._log_cursors[path] = (ino, size)
                return ""

            delta = size - offset
            if delta > max_bytes:
                read_offset = size - max_bytes
                read_len = max_bytes
            else:
                read_offset = offset
                read_len = delta

            os.lseek(fd, read_offset, os.SEEK_SET)
            raw = os.read(fd, read_len)
            self._log_cursors[path] = (ino, read_offset + len(raw))
            text = raw.decode("utf-8", errors="replace")
            if delta > max_bytes:
                # Discard partial first line when tailing a large delta.
                nl = text.find("\n")
                if nl != -1 and nl + 1 < len(text):
                    text = text[nl + 1 :]
            return text
        except OSError:
            return ""
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    # ─── Bounded sliding window eviction helper ────────────────────────────────

    @staticmethod
    def _prune_ip_window(
        store: OrderedDict[str, deque[Any]],
        now: float,
        window_seconds: int,
        max_ips: int = MAX_TRACKED_IPS,
    ) -> None:
        cutoff = now - window_seconds
        stale: list[str] = []
        for ip_key, events in store.items():
            while events and events[0][0] < cutoff:
                events.popleft()
            if not events:
                stale.append(ip_key)
        for ip_key in stale:
            del store[ip_key]
        while len(store) > max_ips:
            store.popitem(last=False)

    def _call_journal_auth_reader(self, *, prime_only: bool = False) -> tuple[str, dict[str, Any]]:
        reader: Any = self._journal_auth_reader
        if reader is None:
            return "", {"available": False, "permission_denied": False, "active_units": [], "error": "unconfigured"}
        try:
            res = reader(prime_only=prime_only) if prime_only else reader()
        except TypeError:
            res = reader()
        if isinstance(res, tuple) and len(res) == 2 and isinstance(res[1], dict):
            return str(res[0] or ""), dict(res[1])
        return str(res or ""), {"available": True, "permission_denied": False, "active_units": ["journald"], "error": None}

    @staticmethod
    def _classify_path_access(path: str) -> str:
        """Return 'readable', 'permission_denied', 'missing', or 'other' for a path."""
        try:
            st = os.lstat(path)
        except PermissionError:
            return "permission_denied"
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "other"
        if stat.S_ISLNK(st.st_mode):
            return "readable"
        if stat.S_ISREG(st.st_mode):
            fd, _ = _open_regular_nofollow(path)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                return "readable"
            return "permission_denied" if not os.access(path, os.R_OK) else "other"
        return "other"

    def _update_ssh_initial_coverage(self) -> None:
        candidates = (
            list(self._auth_log_paths_override)
            if self._auth_log_paths_override is not None
            else list(AUTH_LOG_CANDIDATES)
        )
        readable = []
        denied = 0
        for p in candidates:
            state = self._classify_path_access(p)
            if state == "readable":
                readable.append(p)
            elif state == "permission_denied":
                denied += 1
        if readable:
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "full",
                "source": "file",
                "unreadable_count": denied,
            }
        elif self._journal_auth_reader is not None:
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "full",
                "source": "journald",
                "unreadable_count": denied,
            }
        elif denied > 0:
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "degraded_permissions",
                "source": "none",
                "unreadable_count": denied,
            }
        else:
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "unavailable",
                "source": "none",
                "unreadable_count": 0,
            }

    def get_coverage_status(self) -> dict[str, Any]:
        """Return structured per-detector observability coverage for telemetry and docs."""
        detectors = {k: dict(v) for k, v in self._detector_coverage.items()}
        statuses = [v.get("status", "unavailable") for v in detectors.values()]
        if any(s == "degraded_permissions" for s in statuses) or (
            any(s == "full" for s in statuses) and any(s == "unavailable" for s in statuses)
        ):
            overall = "degraded_permissions" if any(s == "degraded_permissions" for s in statuses) else "partial"
        elif all(s == "full" for s in statuses):
            overall = "full"
        else:
            overall = "unavailable"
        return {
            "overall": overall,
            "euid": self._euid,
            "detectors": detectors,
        }

    # ─── Persistence discovery & hashing ───────────────────────────────────────

    def _collect_dir_paths(
        self,
        directory: str,
        *,
        cap: int,
        suffix: str | None = None,
        perm_errors: list[str] | None = None,
    ) -> list[str]:
        """Collect up to `cap` paths sorted newest-first by mtime_ns so newly created backdoors are never crowded out."""
        try:
            names = os.listdir(directory)
        except PermissionError:
            if perm_errors is not None:
                perm_errors.append(directory)
            return []
        except OSError:
            return []
        entries: list[tuple[int, str]] = []
        for name in names:
            if suffix and not name.endswith(suffix):
                continue
            full = os.path.join(directory, name)
            try:
                st = os.lstat(full)
            except PermissionError:
                if perm_errors is not None:
                    perm_errors.append(full)
                continue
            except OSError:
                continue
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                continue
            mtime_ns = int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))
            entries.append((-mtime_ns, full))
        entries.sort()
        return [item[1] for item in entries[:cap]]

    def _enumerate_persistence_targets(
        self,
        perm_errors: list[str] | None = None,
    ) -> list[tuple[str, str]]:
        """Return bounded `(path, severity)` pairs for high-value Linux persistence targets (incl. symlinks)."""
        targets: list[tuple[str, str]] = []

        # SSH authorized_keys (root + up to 50 home dirs) -> critical
        try:
            root_st = os.lstat(self._root_auth_keys)
            if stat.S_ISLNK(root_st.st_mode) or stat.S_ISREG(root_st.st_mode):
                targets.append((self._root_auth_keys, "critical"))
        except PermissionError:
            if perm_errors is not None:
                perm_errors.append(self._root_auth_keys)
        except OSError:
            pass
        try:
            home_entries = sorted(os.listdir(self._home_root))[:50]
        except PermissionError:
            if perm_errors is not None:
                perm_errors.append(self._home_root)
            home_entries = []
        except OSError:
            home_entries = []
        for user_dir in home_entries:
            ak = os.path.join(self._home_root, user_dir, ".ssh", "authorized_keys")
            try:
                ak_st = os.lstat(ak)
                if stat.S_ISLNK(ak_st.st_mode) or stat.S_ISREG(ak_st.st_mode):
                    targets.append((ak, "critical"))
            except PermissionError:
                if perm_errors is not None:
                    perm_errors.append(ak)
            except OSError:
                pass

        # Cron files (capped to 64 files) -> warning
        cron_targets: list[str] = []
        try:
            cron_st = os.lstat(self._etc_crontab)
            if stat.S_ISLNK(cron_st.st_mode) or stat.S_ISREG(cron_st.st_mode):
                cron_targets.append(self._etc_crontab)
        except PermissionError:
            if perm_errors is not None:
                perm_errors.append(self._etc_crontab)
        except OSError:
            pass
        for d in (self._etc_cron_d, self._spool_cron):
            remaining = max(0, 64 - len(cron_targets))
            if remaining <= 0:
                break
            cron_targets.extend(self._collect_dir_paths(d, cap=remaining, perm_errors=perm_errors))
        targets.extend((p, "warning") for p in cron_targets[:64])

        # Sudoers files (capped to 32 files) -> critical
        sudoers_targets: list[str] = []
        try:
            sudo_st = os.lstat(self._etc_sudoers)
            if stat.S_ISLNK(sudo_st.st_mode) or stat.S_ISREG(sudo_st.st_mode):
                sudoers_targets.append(self._etc_sudoers)
        except PermissionError:
            if perm_errors is not None:
                perm_errors.append(self._etc_sudoers)
        except OSError:
            pass
        remaining_sudo = max(0, 32 - len(sudoers_targets))
        if remaining_sudo > 0:
            sudoers_targets.extend(self._collect_dir_paths(self._etc_sudoers_d, cap=remaining_sudo, perm_errors=perm_errors))
        targets.extend((p, "critical") for p in sudoers_targets[:32])

        # Systemd unit files (capped to 128 .service + 32 .timer files, newest/baselined first) -> critical
        systemd_targets = self._collect_dir_paths(self._systemd_dir, cap=128, suffix=".service", perm_errors=perm_errors)
        targets.extend((p, "critical") for p in systemd_targets)
        timer_targets = self._collect_dir_paths(self._systemd_dir, cap=32, suffix=".timer", perm_errors=perm_errors)
        targets.extend((p, "warning") for p in timer_targets)
        try:
            ld_preload = "/etc/ld.so.preload"
            ld_st = os.lstat(ld_preload)
            if stat.S_ISLNK(ld_st.st_mode) or stat.S_ISREG(ld_st.st_mode):
                targets.append((ld_preload, "critical"))
        except OSError:
            pass

        return targets

    @staticmethod
    def _hash_and_preview_file(path: str) -> tuple[str, int, int, str, bool] | None:
        if os.path.islink(path):
            try:
                st_link = os.lstat(path)
                link_target = os.readlink(path)
            except OSError:
                return None
            marker = f"symlink:{link_target}".encode("utf-8", errors="replace")
            digest = hashlib.sha256(marker).hexdigest()[:12]
            preview = scrub_secrets(f"symlink -> {link_target}")[:300]
            return (
                digest,
                int(getattr(st_link, "st_mtime_ns", int(st_link.st_mtime * 1e9))),
                len(marker),
                preview,
                True,
            )

        fd, st = _open_regular_nofollow(path)
        if fd < 0 or st is None:
            return None
        try:
            data = os.read(fd, MAX_PERSISTENCE_FILE_BYTES)
            digest = hashlib.sha256(data).hexdigest()[:12]
            excerpt = scrub_secrets(data[:600].decode("utf-8", errors="replace")).strip()[:300]
            return digest, int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))), int(st.st_size), excerpt, False
        except OSError:
            return None
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def _build_persistence_baseline(self) -> None:
        baseline: dict[str, tuple[str, int, int, str]] = {}
        perm_errors: list[str] = []
        targets = self._enumerate_persistence_targets(perm_errors=perm_errors)
        unreadable_files = 0
        for path, tier in targets:
            meta = self._hash_and_preview_file(path)
            if meta is not None:
                digest, mtime_ns, size, _excerpt, _is_sym = meta
                baseline[path] = (digest, mtime_ns, size, tier)
            else:
                unreadable_files += 1
        self._persistence_baseline = baseline
        unreadable_total = len(perm_errors) + unreadable_files
        self._detector_coverage["persistence_tamper"] = {
            "status": (
                "unavailable"
                if (not baseline and unreadable_total > 0)
                else ("degraded_permissions" if unreadable_total > 0 else "full")
            ),
            "readable_count": len(baseline),
            "unreadable_count": unreadable_total,
        }

    @staticmethod
    def _sample_public_listener_ports() -> set[int]:
        ports: set[int] = set()
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError, OSError):
            return ports
        for c in conns:
            try:
                if c.status == psutil.CONN_LISTEN and c.laddr and _is_public_bind_addr(c.laddr.ip):
                    ports.add(int(c.laddr.port))
            except (AttributeError, TypeError, ValueError):
                pass
        return ports

    def _get_expected_listener_ports(self) -> set[int]:
        """Collect expected ports from monitored_ports and discovered service_identities (`AG-35`)."""
        expected: set[int] = set()
        if self._config is None:
            return expected
        raw_monitored_ports = getattr(self._config, "monitored_ports", None)
        for p in (raw_monitored_ports or []):
            if isinstance(p, (int, str)) and str(p).isdigit():
                expected.add(int(p))
        for ident in (getattr(self._config, "service_identities", None) or []):
            if not isinstance(ident, dict):
                continue
            for p in (ident.get("ports") or []):
                if isinstance(p, (int, str)) and str(p).isdigit():
                    expected.add(int(p))
        return expected

    def _load_sudo_net_pid_map(
        self, *, force_refresh: bool = False
    ) -> dict[tuple[str, str, str], tuple[int | None, str]]:
        """Delegate cross-UID socket PID/comm resolution to `utils/net_socket_reader.py` (`AG-09`/`WS 3.2`)."""
        try:
            return read_net_pid_map(euid=self._euid, force_refresh=force_refresh)
        except TypeError:
            return read_net_pid_map(euid=self._euid)

    # ─── Detector 1: Suspicious Exec & Fileless Binaries ───────────────────────

    def _detect_suspicious_exec(self) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        ts_iso = datetime.now(timezone.utc).isoformat()
        total_procs = 0
        unreadable_exe = 0
        for proc in psutil.process_iter(["pid", "ppid", "uids", "name", "exe", "cmdline"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                if pid == self._self_pid or pid <= 0:
                    continue
                total_procs += 1
                comm = str(info.get("name") or "").strip() or "unknown"
                raw_exe = info.get("exe")
                exe = str(raw_exe or "").strip()
                raw_cmd = info.get("cmdline")
                cmdline_list = raw_cmd or []
                cmdline_raw = " ".join(str(x) for x in cmdline_list if x is not None).strip()
                if not cmdline_raw and pid > 2:
                    try:
                        with open(f"/proc/{pid}/cmdline", "rb") as _cmd_fh:
                            _raw_cmd_bytes = _cmd_fh.read(4096)
                        if _raw_cmd_bytes:
                            cmdline_list = [
                                part for part in _raw_cmd_bytes.decode("utf-8", errors="replace").split("\x00") if part
                            ]
                            cmdline_raw = " ".join(cmdline_list).strip()
                    except (OSError, PermissionError):
                        pass
                if comm == "unknown" and pid > 2:
                    try:
                        with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as _comm_fh:
                            _comm_val = _comm_fh.read(128).strip()
                            if _comm_val:
                                comm = _comm_val
                    except (OSError, PermissionError):
                        pass
                uids = info.get("uids")
                uid_val = int(uids.real) if uids is not None and hasattr(uids, "real") else None
                ppid_val = int(info.get("ppid") or 0)
                is_kernel_thread = pid == 2 or ppid_val == 2
                # `/proc/<pid>/exe` fails PTRACE_MODE_READ_FSCREDS for cross-UID processes even without hidepid.
                # Only count a PID as unreadable when BOTH `exe` and `cmdline` fail (Phase 3 WS 3.1).
                if not exe and not cmdline_raw and (
                    raw_cmd is None
                    or (not is_kernel_thread and uid_val is not None and uid_val != self._euid and pid > 2)
                ):
                    unreadable_exe += 1
                if not exe and not cmdline_raw:
                    continue
                cmd_candidates = _extract_cmd_exec_candidates(cmdline_list)
                effective_exe = exe or (cmd_candidates[0] if cmd_candidates else "")
                if self._is_trusted_process(comm, effective_exe):
                    continue

                flags: list[str] = []
                norm_exe, is_memfd, is_deleted = _normalize_exe_path(exe)
                if norm_exe:
                    if is_memfd:
                        flags.append("fileless_memfd")
                    elif norm_exe.startswith(_TEMP_EXEC_PREFIXES) and not norm_exe.startswith(_DEV_TEMP_EXEC_PREFIXES):
                        flags.append("temp_dir_exec")
                    if is_deleted and (is_memfd or not norm_exe.startswith(_SYSTEM_PACKAGE_BIN_PREFIXES)):
                        flags.append("deleted_exe")
                elif cmd_candidates:
                    # Fallback when `/proc/<pid>/exe` is unreadable under User=logxal (`AG-09`/`LIVE-12`)
                    for cand in cmd_candidates:
                        norm_cand, cand_memfd, cand_del = _normalize_exe_path(cand)
                        if cand_memfd:
                            flags.append("fileless_memfd")
                            norm_exe = norm_exe or norm_cand
                        elif norm_cand.startswith(_TEMP_EXEC_PREFIXES) and not norm_cand.startswith(_DEV_TEMP_EXEC_PREFIXES):
                            flags.append("temp_dir_exec")
                            norm_exe = norm_exe or norm_cand
                        if cand_del and (cand_memfd or not norm_cand.startswith(_SYSTEM_PACKAGE_BIN_PREFIXES)):
                            flags.append("deleted_exe")

                # Also catch interpreter scripts executed from temp/shm paths even when interpreter binary is /usr/bin/bash
                if cmd_candidates and len(cmd_candidates) > 1 and "temp_dir_exec" not in flags:
                    script_norm, _, _ = _normalize_exe_path(cmd_candidates[1])
                    if script_norm.startswith(_TEMP_EXEC_PREFIXES) and not script_norm.startswith(_DEV_TEMP_EXEC_PREFIXES):
                        flags.append("temp_dir_exec")

                if cmdline_raw:
                    for flag_name, pat in _EXEC_PATTERNS:
                        if pat.search(cmdline_raw):
                            flags.append(flag_name)

                if not flags:
                    continue

                cooldown_entity = norm_exe or comm
                if not self._allow_emit(f"sec:exec:{cooldown_entity}", "critical"):
                    continue

                ppid_val = int(info.get("ppid") or 0)
                cmdline_redacted = scrub_secrets(cmdline_raw)[:300]
                proc_starttime = _read_proc_starttime(pid)

                sig_payload: dict[str, Any] = {
                    "detector": "suspicious_exec",
                    "pid": pid,
                    "ppid": ppid_val,
                    "uid": uid_val,
                    "comm": comm[:100],
                    "exe": effective_exe[:240],
                    "cmdline": cmdline_redacted,
                    "flags": flags,
                }
                if proc_starttime is not None:
                    sig_payload["starttime"] = proc_starttime

                emitted.append(
                    {
                        "type": "security_suspicious_exec",
                        "severity": "critical",
                        "process_name": comm[:100],
                        "description": f"Suspicious execution detected: {comm} ({', '.join(flags)})",
                        "log_context": cmdline_redacted or effective_exe,
                        "metrics_snapshot": {"security_signal": sig_payload},
                        "tta_detected_at": ts_iso,
                    }
                )
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                _fallback_ok = False
                try:
                    _fb_pid = int(getattr(proc, "pid", 0) or 0)
                    if _fb_pid > 2:
                        with open(f"/proc/{_fb_pid}/cmdline", "rb") as _fb_fh:
                            if _fb_fh.read(256).strip():
                                _fallback_ok = True
                except (OSError, PermissionError, ValueError):
                    pass
                if not _fallback_ok:
                    unreadable_exe += 1
                continue
        self._detector_coverage["suspicious_exec"] = {
            "status": "degraded_permissions" if unreadable_exe > 0 else "full",
            "total_procs": total_procs,
            "unreadable_count": unreadable_exe,
        }
        return emitted

    # ─── Detector 2: Persistence & Integrity Tampering ─────────────────────────

    def _is_in_deploy_grace(self, path: str) -> bool:
        """Return True when an authorized Logxal deploy grace marker covers this unit path."""
        try:
            if not os.path.isfile(_DEPLOY_GRACE_PATH):
                return False
            with open(_DEPLOY_GRACE_PATH, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                return False
            expires_at = float(data.get("expires_at") or 0)
            now_wall = time.time()
            if expires_at <= now_wall or (expires_at - now_wall) > 180.0:
                return False
            prefixes = data.get("allow_prefixes") or ["/etc/systemd/system/logxal-"]
            return any(isinstance(pfx, str) and path.startswith(pfx) for pfx in prefixes)
        except Exception:
            return False

    def _detect_persistence_tamper(self) -> list[dict[str, Any]]:
        emitted: list[dict[str, Any]] = []
        ts_iso = datetime.now(timezone.utc).isoformat()
        perm_errors: list[str] = []
        current_targets = self._enumerate_persistence_targets(perm_errors=perm_errors)
        current_map = dict(current_targets)

        # Keep existing baseline entries that still exist on disk in scope so untouched
        # older files don't get reported as deleted when newer files rotate into the top-N scan.
        for existing_path, (_h, _mt, _sz, tier) in list(self._persistence_baseline.items()):
            if existing_path not in current_map and (
                os.path.islink(existing_path) or os.path.isfile(existing_path)
            ):
                current_map[existing_path] = tier

        # Created or modified targets
        readable_targets = 0
        unreadable_targets = 0
        systemd_batch_events: list[dict[str, Any]] = []
        for path, tier in current_map.items():
            meta = self._hash_and_preview_file(path)
            if meta is None:
                unreadable_targets += 1
                continue
            readable_targets += 1
            new_hash, mtime_ns, size, excerpt, is_sym = meta
            prev = self._persistence_baseline.get(path)

            if prev is None:
                self._persistence_baseline[path] = (new_hash, mtime_ns, size, tier)
                if not is_sym and (
                    self._is_in_deploy_grace(path)
                    or (("/systemd/" in path or "/cron" in path) and is_package_maintenance_active())
                ):
                    continue
                if not self._allow_emit(f"sec:persist:{path}", tier):
                    continue
                change_kind = "symlink_tamper" if is_sym else "created"
                evt = {
                    "type": "security_persistence_tamper",
                    "severity": "critical" if is_sym else tier,
                    "description": f"Persistence {'symlink' if is_sym else 'file'} created: {path}",
                    "log_context": excerpt or f"Created {path}",
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "persistence_tamper",
                            "path": path,
                            "change_kind": change_kind,
                            "prev_hash": None,
                            "new_hash": new_hash,
                            "preview": excerpt,
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
                if not is_sym and "/systemd/" in path:
                    systemd_batch_events.append(evt)
                else:
                    emitted.append(evt)
                continue

            prev_hash, _prev_mtime, prev_size, prev_tier = prev
            if new_hash != prev_hash or size != prev_size:
                sev = "critical" if is_sym else (prev_tier or tier)
                self._persistence_baseline[path] = (new_hash, mtime_ns, size, sev)
                if not is_sym and (
                    self._is_in_deploy_grace(path)
                    or (("/systemd/" in path or "/cron" in path) and is_package_maintenance_active())
                ):
                    continue
                if not self._allow_emit(f"sec:persist:{path}", sev):
                    continue
                change_kind = "symlink_tamper" if is_sym else "modified"
                evt = {
                    "type": "security_persistence_tamper",
                    "severity": sev,
                    "description": f"Persistence {'symlink' if is_sym else 'file'} modified: {path}",
                    "log_context": excerpt or f"Modified {path}",
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "persistence_tamper",
                            "path": path,
                            "change_kind": change_kind,
                            "prev_hash": prev_hash,
                            "new_hash": new_hash,
                            "preview": excerpt,
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
                if not is_sym and "/systemd/" in path:
                    systemd_batch_events.append(evt)
                else:
                    emitted.append(evt)

        if len(systemd_batch_events) >= 3:
            paths_list = [
                e["metrics_snapshot"]["security_signal"]["path"]
                for e in systemd_batch_events
            ]
            emitted.append(
                {
                    "type": "security_persistence_tamper",
                    "severity": "warning",
                    "description": f"Batch persistence change: {len(paths_list)} systemd units updated ({paths_list[0]})",
                    "log_context": "\n".join(paths_list[:10]),
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "persistence_tamper",
                            "path": paths_list[0],
                            "paths": paths_list[:15],
                            "change_kind": "batch_modified",
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
            )
        else:
            emitted.extend(systemd_batch_events)

        # Deleted targets
        deleted_paths = [p for p in list(self._persistence_baseline.keys()) if p not in current_map]
        for path in deleted_paths:
            prev_hash, _prev_mtime, _prev_size, sev = self._persistence_baseline.pop(path)
            if self._is_in_deploy_grace(path) or (
                ("/systemd/" in path or "/cron" in path) and is_package_maintenance_active()
            ):
                continue
            if not self._allow_emit(f"sec:persist:{path}", sev):
                continue
            emitted.append(
                {
                    "type": "security_persistence_tamper",
                    "severity": sev,
                    "description": f"Persistence file deleted: {path}",
                    "log_context": f"Deleted {path}",
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "persistence_tamper",
                            "path": path,
                            "change_kind": "deleted",
                            "prev_hash": prev_hash,
                            "new_hash": None,
                            "preview": "Persistence target removed",
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
            )

        unreadable_total = len(perm_errors) + unreadable_targets
        self._detector_coverage["persistence_tamper"] = {
            "status": (
                "unavailable"
                if (readable_targets == 0 and not self._persistence_baseline and unreadable_total > 0)
                else ("degraded_permissions" if unreadable_total > 0 else "full")
            ),
            "readable_count": readable_targets,
            "unreadable_count": unreadable_total,
        }
        return emitted

    # ─── Detector 3: SSH Brute-Force & Compromise-After-Brute-Force ────────────

    def _detect_ssh_bruteforce(self) -> list[dict[str, Any]]:
        candidates = (
            list(self._auth_log_paths_override)
            if self._auth_log_paths_override is not None
            else list(AUTH_LOG_CANDIDATES)
        )
        auth_paths = []
        denied_auth_files = 0
        for p in candidates:
            state = self._classify_path_access(p)
            if state == "readable":
                auth_paths.append(p)
            elif state == "permission_denied":
                denied_auth_files += 1

        deltas: list[str] = []
        for path in auth_paths:
            delta = self._read_log_delta(path)
            if delta:
                deltas.append(delta)

        if auth_paths:
            if not deltas and self._journal_auth_reader is not None:
                # Fall back to journald when auth.log exists only as a zero-byte stub on systemd-only images.
                try:
                    if all(os.path.getsize(p) == 0 for p in auth_paths):
                        j_delta, j_status = self._call_journal_auth_reader(prime_only=False)
                        if j_delta:
                            deltas.append(j_delta)
                except OSError:
                    pass
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "full",
                "source": "file",
                "unreadable_count": denied_auth_files,
            }
        elif self._journal_auth_reader is not None:
            j_delta, j_status = self._call_journal_auth_reader(prime_only=False)
            if j_delta:
                deltas.append(j_delta)
            if j_status.get("available"):
                self._detector_coverage["ssh_bruteforce"] = {
                    "status": "full",
                    "source": "journald",
                    "unreadable_count": denied_auth_files,
                }
            elif j_status.get("permission_denied") or denied_auth_files > 0:
                self._detector_coverage["ssh_bruteforce"] = {
                    "status": "degraded_permissions",
                    "source": "none",
                    "unreadable_count": denied_auth_files + 1,
                    "error": j_status.get("error"),
                }
                return []
            else:
                self._detector_coverage["ssh_bruteforce"] = {
                    "status": "unavailable",
                    "source": "none",
                    "unreadable_count": denied_auth_files,
                    "error": j_status.get("error"),
                }
                return []
        else:
            self._detector_coverage["ssh_bruteforce"] = {
                "status": "degraded_permissions" if denied_auth_files > 0 else "unavailable",
                "source": "none",
                "unreadable_count": denied_auth_files,
            }
            return []

        if not deltas:
            return []

        now = self._time()
        ts_iso = datetime.now(timezone.utc).isoformat()
        trusted_nets = self._get_trusted_networks()

        self._prune_ip_window(self._ssh_failures, now, SSH_WINDOW_SECONDS, MAX_TRACKED_IPS)

        touched_failed_ips: dict[str, list[str]] = {}
        compromise_events: list[tuple[str, str | None, int, list[str], str]] = []
        seen_attempt_keys: set[tuple[str, str, str]] = set()

        for delta in deltas:
            for line in delta.splitlines():
                if not line:
                    continue

                if any(ind in line for ind in _SSH_FAIL_INDICATORS):
                    ip_obj = None
                    for m in _SSH_IP_RE.finditer(line):
                        cand = _parse_ip(m.group(1))
                        if cand is not None:
                            ip_obj = cand
                    if _is_ignored_ip(ip_obj, trusted_nets):
                        continue
                    ip_str = str(ip_obj)
                    user_match = _SSH_FAILED_USER_RE.search(line)
                    target_user = user_match.group(1)[:64] if user_match else None
                    # Deduplicate OpenSSH multi-line logs for the same single auth attempt (Invalid user + PAM + Failed password),
                    # while counting distinct Failed password / Failed keyboard-interactive attempts on a single MaxAuthTries socket.
                    pid_m = re.search(r"\bsshd\[(\d+)\]", line)
                    port_m = re.search(r"\bport\s+(\d+)\b", line)
                    is_explicit_failed_auth = (
                        "Failed password" in line or "Failed keyboard-interactive" in line
                    )
                    if pid_m and port_m:
                        attempt_key = (ip_str, pid_m.group(1), port_m.group(1))
                        if not is_explicit_failed_auth and attempt_key in seen_attempt_keys:
                            continue
                        seen_attempt_keys.add(attempt_key)
                    elif "authentication failure" in line and pid_m:
                        if (ip_str, pid_m.group(1), "*") in seen_attempt_keys:
                            continue
                    if pid_m and port_m:
                        seen_attempt_keys.add((ip_str, pid_m.group(1), "*"))

                    dq = self._ssh_failures.get(ip_str)
                    if dq is None:
                        dq = deque()
                        self._ssh_failures[ip_str] = dq
                    else:
                        self._ssh_failures.move_to_end(ip_str)
                    dq.append((now, target_user))
                    touched_failed_ips.setdefault(ip_str, []).append(line)
                    continue

                if "Accepted " in line:
                    acc_match = _SSH_ACCEPTED_RE.search(line)
                    if not acc_match:
                        continue
                    ip_obj = None
                    for m in _SSH_IP_RE.finditer(line[acc_match.start() :]):
                        cand = _parse_ip(m.group(1))
                        if cand is not None:
                            ip_obj = cand
                    if _is_ignored_ip(ip_obj, trusted_nets):
                        continue
                    ip_str = str(ip_obj)
                    dq = self._ssh_failures.get(ip_str)
                    prior_fails = len(dq) if dq is not None else 0
                    if prior_fails >= SSH_COMPROMISE_PRIOR_FAILS:
                        user_acc = acc_match.group(1)[:64]
                        users = self._collect_unique_users(dq, extra=user_acc)
                        compromise_events.append((ip_str, user_acc, prior_fails, users, line))

        self._prune_ip_window(self._ssh_failures, now, SSH_WINDOW_SECONDS, MAX_TRACKED_IPS)

        emitted: list[dict[str, Any]] = []
        compromised_ips_emitted: set[str] = set()

        # Emit compromise-after-brute-force immediately at critical severity
        for ip_str, user_acc, prior_fails, target_users, sample_line in compromise_events:
            if not self._allow_emit(f"sec:ssh:{ip_str}", "compromise"):
                continue
            compromised_ips_emitted.add(ip_str)
            emitted.append(
                {
                    "type": "security_ssh_bruteforce",
                    "severity": "critical",
                    "process_name": "sshd",
                    "description": (
                        f"Possible SSH compromise after brute-force from {ip_str} "
                        f"(user {user_acc or 'unknown'} accepted after {prior_fails} failures)"
                    ),
                    "log_context": scrub_secrets(sample_line)[:1000],
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "ssh_bruteforce",
                            "source_ip": ip_str,
                            "failed_count": prior_fails,
                            "window_seconds": SSH_WINDOW_SECONDS,
                            "target_users": target_users[:10],
                            "compromise_suspected": True,
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
            )

        # Emit failed auth burst alerts (skip duplicate non-compromise alert for an IP already escalated to compromise this tick)
        for ip_str, sample_lines in touched_failed_ips.items():
            if ip_str in compromised_ips_emitted:
                continue
            dq = self._ssh_failures.get(ip_str)
            if not dq:
                continue
            fail_count = len(dq)
            if fail_count < SSH_WARN_THRESHOLD:
                continue
            sev = "critical" if fail_count >= SSH_CRIT_THRESHOLD else "warning"
            if not self._allow_emit(f"sec:ssh:{ip_str}", sev):
                continue
            target_users = self._collect_unique_users(dq)
            emitted.append(
                {
                    "type": "security_ssh_bruteforce",
                    "severity": sev,
                    "process_name": "sshd",
                    "description": (
                        f"SSH brute-force burst from {ip_str}: "
                        f"{fail_count} failed attempts in {SSH_WINDOW_SECONDS}s"
                    ),
                    "log_context": scrub_secrets("\n".join(sample_lines[-10:]))[:2000],
                    "metrics_snapshot": {
                        "security_signal": {
                            "detector": "ssh_bruteforce",
                            "source_ip": ip_str,
                            "failed_count": fail_count,
                            "window_seconds": SSH_WINDOW_SECONDS,
                            "target_users": target_users[:10],
                            "compromise_suspected": False,
                        }
                    },
                    "tta_detected_at": ts_iso,
                }
            )

        return emitted

    @staticmethod
    def _collect_unique_users(
        dq: deque[tuple[float, str | None]] | None,
        extra: str | None = None,
    ) -> list[str]:
        users: list[str] = []
        seen: set[str] = set()
        if extra:
            clean_extra = scrub_secrets(extra)[:64]
            if clean_extra:
                seen.add(clean_extra)
                users.append(clean_extra)
        if dq:
            for _ts, u in dq:
                if not u:
                    continue
                clean_u = scrub_secrets(u)[:64]
                if clean_u and clean_u not in seen:
                    seen.add(clean_u)
                    users.append(clean_u)
                    if len(users) >= 10:
                        break
        return users[:10]

    # ─── Detector 4: Web / API Scanner & Exploit Probe Burst ───────────────────

    def _detect_web_attack(self) -> list[dict[str, Any]]:
        web_paths = self._resolve_web_log_paths()
        denied_web = 0
        readable_web = []
        for p in web_paths:
            if self._classify_path_access(p) == "permission_denied":
                denied_web += 1
            else:
                readable_web.append(p)
        if not readable_web:
            self._detector_coverage["web_attack"] = {
                "status": "degraded_permissions" if denied_web > 0 else "unavailable",
                "readable_count": 0,
                "unreadable_count": denied_web,
            }
            return []
        self._detector_coverage["web_attack"] = {
            "status": "degraded_permissions" if denied_web > 0 else "full",
            "readable_count": len(readable_web),
            "unreadable_count": denied_web,
        }

        now = self._time()
        ts_iso = datetime.now(timezone.utc).isoformat()
        trusted_nets = self._get_trusted_networks()

        self._prune_ip_window(self._web_events, now, WEB_WINDOW_SECONDS, MAX_TRACKED_IPS)

        touched_ips: dict[str, list[str]] = {}
        for path in readable_web:
            delta = self._read_log_delta(path)
            if not delta:
                continue
            for line in delta.splitlines():
                parsed = _extract_web_log_entry_with_size(line)
                if parsed is None:
                    continue
                raw_ip, raw_uri, status_code, body_bytes = parsed
                _record_http_traffic(status_code, raw_uri, now)
                ip_obj = _parse_ip(raw_ip)
                if _is_ignored_ip(ip_obj, trusted_nets):
                    continue
                ip_str = str(ip_obj)
                is_exploit = _is_exploit_probe_path(raw_uri)
                if status_code not in (401, 403, 404) and not is_exploit:
                    continue

                dq = self._web_events.get(ip_str)
                if dq is None:
                    dq = deque()
                    self._web_events[ip_str] = dq
                else:
                    self._web_events.move_to_end(ip_str)
                dq.append((now, status_code, raw_uri, is_exploit, body_bytes))
                if len(touched_ips.setdefault(ip_str, [])) < 10:
                    touched_ips[ip_str].append(line)

        self._prune_ip_window(self._web_events, now, WEB_WINDOW_SECONDS, MAX_TRACKED_IPS)

        emitted: list[dict[str, Any]] = []
        for ip_str, sample_lines in touched_ips.items():
            dq = self._web_events.get(ip_str)
            if not dq:
                continue
            exploit_hits = 0
            exploit_non_404_hits = 0
            exploit_200_sizes: list[int] = []
            recon_hits = 0
            status_counts: dict[str, int] = {}
            exploit_paths: list[str] = []
            recon_paths: list[str] = []

            for entry in dq:
                _ts, status_code, uri, is_exploit = entry[0], entry[1], entry[2], entry[3]
                body_bytes = entry[4] if len(entry) > 4 else None
                sk = str(status_code)
                status_counts[sk] = status_counts.get(sk, 0) + 1
                redacted_uri = scrub_secrets(uri)[:180]
                if is_exploit:
                    exploit_hits += 1
                    if status_code in (200, 201, 206, 500, 502, 503, 504):
                        exploit_non_404_hits += 1
                        if status_code == 200 and isinstance(body_bytes, int):
                            exploit_200_sizes.append(body_bytes)
                    if redacted_uri not in exploit_paths and len(exploit_paths) < 5:
                        exploit_paths.append(redacted_uri)
                if status_code in (401, 403, 404):
                    recon_hits += 1
                    if redacted_uri not in recon_paths and len(recon_paths) < 5:
                        recon_paths.append(redacted_uri)

            spa_uniform_200 = (
                len(exploit_200_sizes) >= 3
                and len(exploit_paths) >= 2
                and len(set(exploit_200_sizes)) == 1
                and exploit_200_sizes[0] >= 1024
                and exploit_non_404_hits == len(exploit_200_sizes)
            )
            is_pure_404 = (
                bool(status_counts)
                and status_counts.get("404", 0) > 0
                and sum(status_counts.values()) == status_counts.get("404", 0)
            )
            if (exploit_hits >= WEB_EXPLOIT_THRESHOLD or recon_hits >= WEB_RECON_THRESHOLD) and is_pure_404:
                if self._allow_emit(f"sec:web:{ip_str}:pure_404_filtered", "info"):
                    from utils.noise_shield import record_noise_shield_event

                    self._noise_shield_counts["web_404_scan"] = (
                        self._noise_shield_counts.get("web_404_scan", 0) + 1
                    )
                    record_noise_shield_event("web_404_scan", 1)
                    logger.info(
                        "web_404_scan_filtered_locally",
                        source_ip=ip_str,
                        hits=max(exploit_hits, recon_hits),
                    )
                continue

            if exploit_hits >= WEB_EXPLOIT_THRESHOLD:
                exploit_sev = "critical" if (exploit_non_404_hits > 0 and not spa_uniform_200) else "warning"
                if self._allow_emit(f"sec:web:{ip_str}:exploit_probe", exploit_sev):
                    sig_obj: dict[str, Any] = {
                        "detector": "web_attack",
                        "source_ip": ip_str,
                        "request_count": exploit_hits,
                        "recon_hits": recon_hits,
                        "window_seconds": WEB_WINDOW_SECONDS,
                        "status_counts": status_counts,
                        "attack_pattern": "exploit_probe",
                        "sample_paths": exploit_paths[:5],
                    }
                    if spa_uniform_200:
                        sig_obj["spa_uniform_200"] = True
                    emitted.append(
                        {
                            "type": "security_web_attack",
                            "severity": exploit_sev,
                            "description": (
                                f"Web exploit probe burst from {ip_str}: "
                                f"{exploit_hits} probes in {WEB_WINDOW_SECONDS}s"
                            ),
                            "log_context": scrub_secrets("\n".join(sample_lines))[:2000],
                            "metrics_snapshot": {"security_signal": sig_obj},
                            "tta_detected_at": ts_iso,
                        }
                    )
            elif recon_hits >= WEB_RECON_THRESHOLD:
                if self._allow_emit(f"sec:web:{ip_str}:recon_burst", "warning"):
                    emitted.append(
                        {
                            "type": "security_web_attack",
                            "severity": "warning",
                            "description": (
                                f"Web 401/403/404 recon burst from {ip_str}: "
                                f"{recon_hits} responses in {WEB_WINDOW_SECONDS}s"
                            ),
                            "log_context": scrub_secrets("\n".join(sample_lines))[:2000],
                            "metrics_snapshot": {
                                "security_signal": {
                                    "detector": "web_attack",
                                    "source_ip": ip_str,
                                    "request_count": recon_hits,
                                    "window_seconds": WEB_WINDOW_SECONDS,
                                    "status_counts": status_counts,
                                    "attack_pattern": "recon_burst",
                                    "sample_paths": recon_paths[:5],
                                }
                            },
                            "tta_detected_at": ts_iso,
                        }
                    )

        return emitted

    # ─── Detector 5: Outbound C2 / Unexpected Public Listener ──────────────────

    @staticmethod
    def _lookup_proc_meta(pid: int | None, cache: dict[int, tuple[str, str]]) -> tuple[str, str]:
        if not pid or pid <= 0:
            return "unknown", ""
        if pid in cache:
            return cache[pid]
        try:
            proc = psutil.Process(pid)
            comm = (proc.name() or "").strip() or "unknown"
            try:
                exe = (proc.exe() or "").strip()
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                exe = ""
                try:
                    _cands = _extract_cmd_exec_candidates(proc.cmdline() or [])
                    if _cands:
                        exe = _cands[0]
                except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                    pass
            cache[pid] = (comm, exe)
            return comm, exe
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            cache[pid] = ("unknown", "")
            return "unknown", ""

    def _detect_c2_network(self) -> list[dict[str, Any]]:
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            self._detector_coverage["c2_network"] = {
                "status": "unavailable",
                "unreadable_count": 1,
                "reason": "net_connections_access_denied",
            }
            return []
        except OSError as exc:
            self._detector_coverage["c2_network"] = {
                "status": "unavailable",
                "unreadable_count": 1,
                "reason": str(exc),
            }
            return []

        total_conns = 0
        pid_hidden_conns = 0
        emitted: list[dict[str, Any]] = []
        ts_iso = datetime.now(timezone.utc).isoformat()
        trusted_nets = self._get_trusted_networks()
        monitored_ports = self._get_expected_listener_ports()
        proc_cache: dict[int, tuple[str, str]] = {}
        sudo_pid_map: dict[tuple[str, str, str], tuple[int | None, str]] | None = None
        seen_unres = getattr(self, "_seen_unresolved_listeners", None)
        if seen_unres is None:
            seen_unres = set()
            self._seen_unresolved_listeners = seen_unres
        forced_refresh_this_tick = False

        def _resolve_pid_comm(c_obj, state_label: str, *, allow_force_refresh: bool = False) -> tuple[int | None, str, str]:
            nonlocal sudo_pid_map, forced_refresh_this_tick
            pid_val = getattr(c_obj, "pid", None)
            if pid_val:
                c_comm, c_exe = self._lookup_proc_meta(pid_val, proc_cache)
                return pid_val, c_comm, c_exe
            if sudo_pid_map is None:
                sudo_pid_map = self._load_sudo_net_pid_map(force_refresh=False)
            if getattr(c_obj, "laddr", None):
                la = normalize_socket_endpoint(f"{c_obj.laddr.ip}:{c_obj.laddr.port}")
                ra = normalize_socket_endpoint(
                    f"{c_obj.raddr.ip}:{c_obj.raddr.port}"
                    if getattr(c_obj, "raddr", None)
                    else ("0.0.0.0:*" if ":" not in c_obj.laddr.ip else "[::]:*")
                )
                hit = (sudo_pid_map.get((state_label, la, ra)) or sudo_pid_map.get((state_label, la, "*"))) if sudo_pid_map else None
                if hit is None and allow_force_refresh and not forced_refresh_this_tick:
                    forced_refresh_this_tick = True
                    sudo_pid_map = self._load_sudo_net_pid_map(force_refresh=True)
                    hit = (sudo_pid_map.get((state_label, la, ra)) or sudo_pid_map.get((state_label, la, "*"))) if sudo_pid_map else None
                if hit:
                    h_pid, h_comm = hit
                    if h_pid:
                        l_comm, l_exe = self._lookup_proc_meta(h_pid, proc_cache)
                        return h_pid, (h_comm if h_comm != "unknown" else l_comm), l_exe
                    return h_pid, h_comm, ""
            return None, "unknown", ""

        for c in conns:
            try:
                laddr = c.laddr
                raddr = c.raddr
                raw_pid = getattr(c, "pid", None)
                total_conns += 1
                if raw_pid == self._self_pid:
                    continue

                # Check newly opened unexpected public listener
                if c.status == psutil.CONN_LISTEN and laddr and _is_public_bind_addr(laddr.ip):
                    local_port = int(laddr.port)
                    should_force = (
                        local_port not in self._listener_ports_baseline
                        and local_port not in seen_unres
                    )
                    pid, comm, exe = _resolve_pid_comm(c, "LISTEN", allow_force_refresh=should_force)
                    if pid is None:
                        pid_hidden_conns += 1
                        seen_unres.add(local_port)
                    if pid == self._self_pid:
                        continue
                    if local_port in self._listener_ports_baseline:
                        continue
                    if self._is_trusted_process(comm, exe):
                        continue
                    norm_exe, is_memfd, is_deleted = _normalize_exe_path(exe)
                    deleted_untrusted = is_deleted and (
                        is_memfd or not norm_exe.startswith(_SYSTEM_PACKAGE_BIN_PREFIXES)
                    )
                    suspicious_proc = (
                        is_memfd
                        or norm_exe.startswith(_TEMP_EXEC_PREFIXES)
                        or deleted_untrusted
                        or comm in _SHELL_INTERPRETERS
                    )
                    if local_port in monitored_ports and not suspicious_proc:
                        continue
                    sev = "critical" if suspicious_proc else "warning"
                    if not self._allow_emit(f"sec:c2:listen:{local_port}", sev):
                        continue
                    if not suspicious_proc:
                        # Learn benign/non-suspicious new listeners after initial warning (`AG-35`).
                        self._listener_ports_baseline.add(local_port)
                    proc_starttime = _read_proc_starttime(pid)
                    sig_listen: dict[str, Any] = {
                        "detector": "c2_network",
                        "reason": "unexpected_public_listener",
                        "remote_ip": None,
                        "remote_port": None,
                        "local_port": local_port,
                        "pid": pid,
                        "comm": comm[:100],
                        "exe": exe[:240],
                    }
                    if proc_starttime is not None:
                        sig_listen["starttime"] = proc_starttime
                    emitted.append(
                        {
                            "type": "security_c2_network",
                            "severity": sev,
                            "port": local_port,
                            "process_name": comm[:100],
                            "description": (
                                f"Unexpected public listener on {laddr.ip}:{local_port} ({comm})"
                            ),
                            "log_context": scrub_secrets(f"LISTEN {laddr.ip}:{local_port} pid={pid} comm={comm} exe={exe}")[:500],
                            "metrics_snapshot": {"security_signal": sig_listen},
                            "tta_detected_at": ts_iso,
                        }
                    )
                    continue

                # Check suspicious outbound ESTABLISHED socket to external IP
                if c.status == psutil.CONN_ESTABLISHED and raddr and raddr.ip:
                    remote_ip_obj = _parse_ip(raddr.ip)
                    if not _is_external_ip(remote_ip_obj) or _is_ignored_ip(remote_ip_obj, trusted_nets):
                        continue
                    remote_ip_str = str(remote_ip_obj)
                    remote_port = int(raddr.port)
                    local_port = int(laddr.port) if laddr else None

                    pid, comm, exe = _resolve_pid_comm(
                        c,
                        "ESTAB",
                        allow_force_refresh=(remote_port in _C2_HIGH_RISK_PORTS),
                    )
                    if pid is None:
                        pid_hidden_conns += 1
                    if pid == self._self_pid:
                        continue
                    if self._is_trusted_process(comm, exe):
                        continue

                    norm_exe, is_memfd, is_deleted = _normalize_exe_path(exe)
                    deleted_untrusted = is_deleted and (
                        is_memfd or not norm_exe.startswith(_SYSTEM_PACKAGE_BIN_PREFIXES)
                    )
                    exe_flagged = is_memfd or norm_exe.startswith(_TEMP_EXEC_PREFIXES) or deleted_untrusted
                    shell_c2_port = comm in _SHELL_INTERPRETERS and remote_port in _C2_HIGH_RISK_PORTS
                    unowned_c2_port = pid is None and remote_port in _C2_HIGH_RISK_PORTS
                    if not (exe_flagged or shell_c2_port or unowned_c2_port):
                        continue

                    if exe_flagged:
                        reason = "temp_or_fileless_outbound_c2"
                        out_sev = "critical"
                    elif shell_c2_port:
                        reason = "shell_high_risk_c2_port"
                        out_sev = "critical"
                    else:
                        reason = "unowned_high_risk_c2_port"
                        out_sev = "warning"
                    if not self._allow_emit(f"sec:c2:{remote_ip_str}:{remote_port}", out_sev):
                        continue

                    proc_starttime = _read_proc_starttime(pid)
                    sig_out: dict[str, Any] = {
                        "detector": "c2_network",
                        "reason": reason,
                        "remote_ip": remote_ip_str,
                        "remote_port": remote_port,
                        "local_port": local_port,
                        "pid": pid,
                        "comm": comm[:100],
                        "exe": exe[:240],
                    }
                    if proc_starttime is not None:
                        sig_out["starttime"] = proc_starttime

                    emitted.append(
                        {
                            "type": "security_c2_network",
                            "severity": out_sev,
                            "port": remote_port,
                            "process_name": comm[:100],
                            "description": (
                                f"Suspicious outbound external connection to {remote_ip_str}:{remote_port} "
                                f"from {comm} ({reason})"
                            ),
                            "log_context": scrub_secrets(
                                f"ESTABLISHED -> {remote_ip_str}:{remote_port} pid={pid} comm={comm} exe={exe}"
                            )[:500],
                            "metrics_snapshot": {"security_signal": sig_out},
                            "tta_detected_at": ts_iso,
                        }
                    )
            except (AttributeError, TypeError, ValueError, OSError, psutil.Error) as exc:
                logger.debug("c2_connection_inspect_skipped", error=str(exc))

        self._detector_coverage["c2_network"] = {
            "status": "degraded_permissions" if pid_hidden_conns > 0 else "full",
            "total_connections": total_conns,
            "unreadable_count": pid_hidden_conns,
        }
        return emitted

    # ─── Orchestration & Fault Isolation ───────────────────────────────────────

    def run_tick(self, *, is_paused: bool = False) -> list[dict[str, Any]]:
        """
        Execute all 5 behavioral security detectors with strict per-detector isolation.
        Returns generated incident payloads; emits nothing when paused or disabled.
        """
        if is_paused:
            return []
        if self._config is not None and not getattr(self._config, "security_runtime_enabled", True):
            return []

        incidents: list[dict[str, Any]] = []
        detectors: tuple[tuple[str, Callable[[], list[dict[str, Any]]]], ...] = (
            ("suspicious_exec", self._detect_suspicious_exec),
            ("persistence_tamper", self._detect_persistence_tamper),
            ("ssh_bruteforce", self._detect_ssh_bruteforce),
            ("web_attack", self._detect_web_attack),
            ("c2_network", self._detect_c2_network),
        )
        for name, fn in detectors:
            try:
                incidents.extend(fn())
            except Exception as exc:
                logger.warning("security_detector_failed", detector=name, error=str(exc))
        _publish_runtime_security_coverage(self.get_coverage_status())
        return incidents


_HTTP_TRAFFIC_LOCK = threading.Lock()
_HTTP_BUCKET_SECONDS = 10
_HTTP_BUCKET_COUNT = 30
# Each entry: [bucket_id_epoch_10s, total_requests, status_5xx]
_HTTP_TRAFFIC_RING: list[list[int]] = [[0, 0, 0] for _ in range(_HTTP_BUCKET_COUNT)]
_HTTP_SYNTHETIC_PREFIXES = (
    "/agent/heartbeat",
    "/agent/metrics",
    "/agent/incident",
    "/agent/commands",
    "/agent/ws",
    "/health",
    "/healthz",
)


def reset_http_traffic_stats() -> None:
    """Reset the rolling 5-minute HTTP traffic ring buffer (used by tests)."""
    with _HTTP_TRAFFIC_LOCK:
        for i in range(_HTTP_BUCKET_COUNT):
            _HTTP_TRAFFIC_RING[i] = [0, 0, 0]


def _record_http_traffic(status_code: int, raw_uri: str, now_ts: float) -> None:
    if not (100 <= int(status_code) <= 599):
        return
    clean_path = str(raw_uri or "").split("?", 1)[0].strip().lower()
    if any(clean_path.startswith(pfx) for pfx in _HTTP_SYNTHETIC_PREFIXES):
        return
    bucket_id = int(now_ts // _HTTP_BUCKET_SECONDS)
    idx = bucket_id % _HTTP_BUCKET_COUNT
    is_5xx = 1 if int(status_code) >= 500 else 0
    with _HTTP_TRAFFIC_LOCK:
        slot = _HTTP_TRAFFIC_RING[idx]
        if slot[0] != bucket_id:
            slot[0] = bucket_id
            slot[1] = 0
            slot[2] = 0
        slot[1] += 1
        slot[2] += is_5xx


def get_recent_http_traffic_stats(
    window_seconds: int = 300,
    *,
    now_ts: float | None = None,
) -> dict[str, int | float | bool]:
    """Return rolling HTTP request & 5xx counts over the last `window_seconds` (`Phase 1 §1.4`)."""
    now_val = time.monotonic() if now_ts is None else float(now_ts)
    cur_bucket = int(now_val // _HTTP_BUCKET_SECONDS)
    num_buckets = max(1, min(_HTTP_BUCKET_COUNT, int(window_seconds // _HTTP_BUCKET_SECONDS)))
    min_bucket = cur_bucket - num_buckets + 1
    total_reqs = 0
    status_5xx = 0
    with _HTTP_TRAFFIC_LOCK:
        for slot in _HTTP_TRAFFIC_RING:
            if min_bucket <= slot[0] <= cur_bucket:
                total_reqs += slot[1]
                status_5xx += slot[2]
    rate = round((100.0 * status_5xx / total_reqs), 2) if total_reqs > 0 else 0.0
    return {
        "total_requests": total_reqs,
        "status_5xx": status_5xx,
        "error_rate_pct": rate,
        "available": total_reqs > 0,
    }


def _create_security_monitor(
    config_obj: Any,
    dedup_tracker: DedupTracker | None,
    journal_reader: JournaldAuthReader,
) -> SecurityRuntimeMonitor:
    """Instantiate SecurityRuntimeMonitor off the asyncio event loop (`AG-34`)."""
    try:
        return SecurityRuntimeMonitor(
            config_obj=config_obj,
            dedup_tracker=dedup_tracker,
            journal_auth_reader=journal_reader.read_delta,
        )
    except TypeError:
        return SecurityRuntimeMonitor(
            config_obj=config_obj,
            dedup_tracker=dedup_tracker,
        )


async def security_runtime_loop(
    config_obj: Any,
    incident_queue: asyncio.Queue,
    run_event: asyncio.Event,
    dedup_tracker: DedupTracker | None = None,
    interval: float = TICK_INTERVAL_SECONDS,
) -> None:
    """Periodic 30s runtime security monitor worker running inside agent TaskGroup."""
    journal_reader = JournaldAuthReader()
    monitor = await asyncio.to_thread(
        _create_security_monitor,
        config_obj,
        dedup_tracker,
        journal_reader,
    )
    while True:
        try:
            is_paused = not run_event.is_set()
            incidents = await asyncio.to_thread(monitor.run_tick, is_paused=is_paused)
            for inc in incidents:
                try:
                    incident_queue.put_nowait(inc)
                except asyncio.QueueFull:
                    logger.warning(
                        "security_runtime_queue_full",
                        event_type=inc.get("type"),
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("security_runtime_tick_error", error=str(exc))

        await asyncio.sleep(interval)
