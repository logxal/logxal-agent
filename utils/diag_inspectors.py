"""
Logxal Agent — Strictly Read-Only Live Inspection `diag_rpc` Handlers

Implements bounded, secret-scrubbed, non-mutating system inspection ops for the
autonomous investigation pipeline:
- `inspect_processes`: psutil process tree + anomaly flags (/tmp, deleted, parent shell)
- `inspect_network`: listening/established sockets + external IP classification
- `inspect_persistence`: allowlisted cron, recent systemd units, authorized_keys metadata
- `inspect_journal`: unit-validated read-only `journalctl` query (`shell=False`)
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import posixpath
import re
import socket
import stat
import subprocess  # nosec B404
import time
from datetime import datetime, timezone
from typing import Any

import psutil

from executor.whitelist import _SYSTEMD_UNIT_RE
from utils.logger import get_logger
from utils.redactor import scrub_secrets

logger = get_logger("utils.diag_inspectors")

MAX_DIAG_PAYLOAD_BYTES = 16 * 1024
MAX_JOURNAL_OUTPUT_BYTES = 12 * 1024
DIAG_OP_TIMEOUT_SECONDS = 4.5
_MAX_CMDLINE_CHARS = 240
_MAX_LINE_CHARS = 240
_MAX_PERSISTENCE_FILE_BYTES = 64 * 1024
_MAX_KEY_COMMENT_CHARS = 64

_TEMP_EXEC_PREFIXES = (
    "/tmp/",  # noqa: S108  # nosec B108
    "/dev/shm/",  # noqa: S108  # nosec B108
    "/var/tmp/",  # noqa: S108  # nosec B108
    "/run/shm/",  # noqa: S108  # nosec B108
)
_WEB_APP_PARENTS = frozenset({
    "nginx",
    "apache2",
    "httpd",
    "caddy",
    "node",
    "nodejs",
    "python",
    "python2",
    "python3",
    "php-fpm",
    "gunicorn",
    "uvicorn",
    "java",
    "ruby",
})
_SUSPICIOUS_CHILD_SHELLS = frozenset({
    "sh",
    "bash",
    "dash",
    "zsh",
    "curl",
    "wget",
    "nc",
    "ncat",
    "socat",
    "perl",
})
_ALLOWED_JOURNAL_PRIORITIES = frozenset({"err", "warning", "info"})

# Patchable root/path constants for clean unit testing and symlink confinement.
ETC_CRONTAB_PATH = "/etc/crontab"
ETC_CRON_D_DIR = "/etc/cron.d"
SPOOL_CRON_DIR = "/var/spool/cron/crontabs"
SYSTEMD_SYSTEM_DIR = "/etc/systemd/system"
ROOT_SSH_AUTH_KEYS = "/root/.ssh/authorized_keys"
HOME_ROOT_DIR = "/home"
SUDOERS_OP_PORTS_PATH = "/opt/logxal/logxal-agent/sudoers-ops/op_ports.sh"
SUDOERS_OP_JOURNALCTL_PATH = "/opt/logxal/logxal-agent/sudoers-ops/op_journalctl.sh"
_SSH_KEY_TYPES = frozenset({
    "ssh-rsa",
    "ssh-dss",
    "ssh-ed25519",
    "ssh-ed448",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
})

_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_CMDLINE_FLAG_SECRET_RE = re.compile(
    r"(?i)(^|\s)(--?(?:password|passwd|pwd|token|secret|api[-_]?key|auth(?:[-_]?token)?|bearer)(?:=|\s+))([^\s\"']+|\"[^\"]*\"|'[^']*')"
)
_SHORT_PASS_FLAG_RE = re.compile(r"(^|\s)(-p)(?!\d+\b)([^\s-][^\s]*)")
_SENSITIVE_FILENAME_RE = re.compile(
    r"(?i)(?:^shadow$|^gshadow$|^passwd$|^id_|^\.env(?:\.|$)|config\.env|spool\.db|(?:\.db|\.sqlite|\.sqlite3)[.-]|\.(?:key|pem|p12|pfx|age|db|db-wal|db-shm|db-journal|sqlite|sqlite-wal|sqlite-shm|sqlite-journal|sqlite3|sqlite3-wal|sqlite3-shm|sqlite3-journal|corrupt)$)"
)


def _clamp_int(raw: Any, *, default: int, min_v: int, max_v: int) -> int:
    try:
        val = int(raw) if raw is not None else default
    except (TypeError, ValueError):
        return default
    return max(min_v, min(val, max_v))


def scrub_diag_text(text: str, *, max_chars: int | None = None) -> str:
    """Apply secret, CLI flag secret, and email PII redaction without mangling structure."""
    if not text:
        return ""
    cleaned = scrub_secrets(text, strip_ansi=True)
    cleaned = _CMDLINE_FLAG_SECRET_RE.sub(r"\g<1>\g<2>***REDACTED***", cleaned)
    cleaned = _SHORT_PASS_FLAG_RE.sub(r"\g<1>\g<2>***REDACTED***", cleaned)
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    if max_chars is not None and len(cleaned) > max_chars:
        if max_chars <= 3:
            return cleaned[:max_chars]
        return cleaned[: max_chars - 3] + "..."
    return cleaned


def _truncate_utf8_tail_clean(text: str, max_bytes: int) -> str:
    """Keep trailing `max_bytes` of UTF-8 text aligned cleanly on a line boundary."""
    encoded = text.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return text
    sliced = encoded[-max_bytes:].decode("utf-8", errors="ignore")
    nl = sliced.find("\n")
    if nl != -1 and nl + 1 < len(sliced):
        return sliced[nl + 1 :]
    return sliced


def bound_diag_payload(payload: dict[str, Any], max_bytes: int = MAX_DIAG_PAYLOAD_BYTES) -> dict[str, Any]:
    """Ensure the serialized `diag_rpc_result` JSON envelope stays <= `max_bytes` UTF-8."""
    def _size(obj: dict[str, Any]) -> int:
        return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    if _size(payload) <= max_bytes:
        return payload

    bounded = dict(payload)
    if isinstance(bounded.get("error"), str):
        bounded["error"] = scrub_diag_text(bounded["error"], max_chars=512)
    if isinstance(bounded.get("content"), str) and _size(bounded) > max_bytes:
        overhead = _size({**bounded, "content": ""})
        budget = max(256, max_bytes - overhead - 64)
        bounded["content"] = _truncate_utf8_tail_clean(bounded["content"], budget)
        bounded["truncated"] = True
    data = bounded.get("data")
    if isinstance(data, dict):
        data = dict(data)
        data["truncated"] = True
        bounded["data"] = data

        if isinstance(data.get("output"), str) and _size(bounded) > max_bytes:
            # Trim journal/output string progressively from tail
            overhead = _size({**bounded, "data": {**data, "output": ""}})
            budget = max(256, max_bytes - overhead - 64)
            data["output"] = _truncate_utf8_tail_clean(data["output"], budget)

        trim_keys = (
            "processes",
            "anomalies",
            "established",
            "listening",
            "cron_entries",
            "recent_systemd_units",
            "ssh_authorized_keys",
        )
        while _size(bounded) > max_bytes:
            largest_key = None
            largest_len = 0
            for k in trim_keys:
                val = data.get(k)
                if isinstance(val, list) and len(val) > largest_len:
                    largest_len = len(val)
                    largest_key = k
            if not largest_key or largest_len == 0:
                break
            keep = max(0, largest_len // 2)
            data[largest_key] = data[largest_key][:keep]

        if _size(bounded) > max_bytes and isinstance(data.get("output"), str):
            data["output"] = _truncate_utf8_tail_clean(data["output"], 512)

    if _size(bounded) > max_bytes:
        return {
            "type": "diag_rpc_result",
            "request_id": bounded.get("request_id"),
            "ok": bool(bounded.get("ok", True)),
            "data": {"truncated": True},
        }
    return bounded


def _normalize_proc_base(name: str, exe_path: str) -> str:
    candidate = (name or "").strip().lower()
    if not candidate and exe_path:
        clean_exe = exe_path[:-10] if exe_path.endswith(" (deleted)") else exe_path
        candidate = posixpath.basename(clean_exe).lower()
    for prefix in ("python", "php-fpm", "node", "ruby"):
        if candidate.startswith(prefix):
            if candidate == prefix:
                return prefix
            if prefix == "python" and candidate.startswith("python3"):
                return "python3"
            if prefix == "python" and candidate.startswith("python2"):
                return "python2"
            if prefix == "php-fpm":
                return "php-fpm"
    return candidate


def _resolve_proc_exe(pid: int, fallback_exe: str | None) -> tuple[str, bool]:
    proc_exe = f"/proc/{pid}/exe"
    try:
        return os.readlink(proc_exe), False
    except PermissionError:
        return str(fallback_exe or ""), True
    except OSError:
        return str(fallback_exe or ""), False


def inspect_processes(args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read-only process inventory + suspicious anomaly detection via `psutil`."""
    params = args if isinstance(args, dict) else {}
    sort_raw = str(params.get("sort_by") or "cpu").strip().lower()
    sort_by = "memory" if sort_raw == "memory" else "cpu"
    limit = _clamp_int(params.get("limit"), default=15, min_v=1, max_v=25)
    raw_inc_anom = params.get("include_anomalies", True)
    include_anomalies = (
        raw_inc_anom.lower() not in ("0", "false", "no")
        if isinstance(raw_inc_anom, str)
        else bool(raw_inc_anom)
    )

    records: list[dict[str, Any]] = []
    live_cpu_probes: list[tuple[dict[str, Any], Any]] = []
    pid_to_name: dict[int, str] = {}
    anomalies: list[dict[str, Any]] = []
    exe_unreadable_count = 0

    attrs = [
        "pid",
        "ppid",
        "name",
        "username",
        "cpu_percent",
        "memory_percent",
        "memory_info",
        "status",
        "create_time",
        "cmdline",
    ]
    for proc in psutil.process_iter(attrs):
        try:
            info = proc.info
            pid = int(info.get("pid") or 0)
            ppid = int(info.get("ppid") or 0)
            name = str(info.get("name") or "")
            pid_to_name[pid] = name
            exe_path, exe_denied = _resolve_proc_exe(pid, None)
            if exe_denied and pid != os.getpid():
                exe_unreadable_count += 1
            raw_cmdline = info.get("cmdline") or []
            argv0 = str(raw_cmdline[0]) if isinstance(raw_cmdline, list) and raw_cmdline else ""
            joined_cmd = " ".join(str(x) for x in raw_cmdline) if isinstance(raw_cmdline, list) else str(raw_cmdline or "")
            cmdline = scrub_diag_text(joined_cmd, max_chars=_MAX_CMDLINE_CHARS)

            mem_info = info.get("memory_info")
            rss_bytes = getattr(mem_info, "rss", 0) if mem_info is not None else 0
            rss_mb = round(float(rss_bytes or 0) / (1024 * 1024), 2)
            cpu_pct = round(float(info.get("cpu_percent") or 0.0), 2)
            mem_pct = round(float(info.get("memory_percent") or 0.0), 2)
            create_time = info.get("create_time")

            rec = {
                "pid": pid,
                "ppid": ppid,
                "parent_name": "",
                "name": name,
                "username": str(info.get("username") or ""),
                "cpu_percent": cpu_pct,
                "memory_percent": mem_pct,
                "rss_mb": rss_mb,
                "status": str(info.get("status") or ""),
                "create_time": round(float(create_time), 2) if create_time is not None else None,
                "exe": scrub_diag_text(exe_path, max_chars=240),
                "cmdline": cmdline,
                "_raw_exe": exe_path,
                "_raw_argv0": argv0,
            }
            records.append(rec)
            if callable(getattr(proc, "cpu_percent", None)):
                live_cpu_probes.append((rec, proc))
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    # Capture a short 0.15s CPU delta when live psutil.Process objects exist so newly spawned processes don't read 0.0%.
    if live_cpu_probes and sort_by == "cpu":
        time.sleep(0.15)
        for rec, proc in live_cpu_probes:
            try:
                rec["cpu_percent"] = round(float(proc.cpu_percent(interval=None) or 0.0), 2)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

    for rec in records:
        ppid = rec["ppid"]
        parent_name = pid_to_name.get(ppid, "")
        if not parent_name and ppid > 0:
            try:
                parent_name = psutil.Process(ppid).name() or ""
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                parent_name = ""
        rec["parent_name"] = parent_name

        if include_anomalies and len(anomalies) < 25:
            raw_exe = rec["_raw_exe"]
            raw_argv0 = rec["_raw_argv0"]
            if raw_exe.endswith(" (deleted)"):
                anomalies.append({
                    "flag": "deleted_binary",
                    "pid": rec["pid"],
                    "name": rec["name"],
                    "detail": rec["exe"],
                })
            norm_exe = posixpath.normpath(raw_exe[:-10] if raw_exe.endswith(" (deleted)") else raw_exe) if raw_exe else ""
            norm_argv0 = posixpath.normpath(raw_argv0) if raw_argv0.startswith("/") else raw_argv0
            if (norm_exe.startswith(_TEMP_EXEC_PREFIXES) or norm_argv0.startswith(_TEMP_EXEC_PREFIXES)):
                anomalies.append({
                    "flag": "temp_dir_execution",
                    "pid": rec["pid"],
                    "name": rec["name"],
                    "detail": rec["exe"] or scrub_diag_text(norm_argv0, max_chars=180),
                })
            parent_base = _normalize_proc_base(parent_name, "")
            child_base = _normalize_proc_base(rec["name"], raw_exe)
            if parent_base in _WEB_APP_PARENTS and child_base in _SUSPICIOUS_CHILD_SHELLS:
                anomalies.append({
                    "flag": "suspicious_parent_shell",
                    "pid": rec["pid"],
                    "ppid": ppid,
                    "parent_name": parent_name,
                    "name": rec["name"],
                    "cmdline": rec["cmdline"],
                })

    if sort_by == "memory":
        records.sort(key=lambda r: (r["rss_mb"], r["memory_percent"]), reverse=True)
    else:
        records.sort(key=lambda r: (r["cpu_percent"], r["rss_mb"]), reverse=True)

    trimmed = []
    for rec in records[:limit]:
        clean_rec = {k: v for k, v in rec.items() if not k.startswith("_")}
        trimmed.append(clean_rec)

    return {
        "ok": True,
        "data": {
            "sort_by": sort_by,
            "total_inspected": len(records),
            "processes": trimmed,
            "anomalies": anomalies if include_anomalies else [],
            "limited_by_permissions": exe_unreadable_count > 0,
            "exe_unreadable_count": exe_unreadable_count,
        },
    }


def _is_external_ip(ip_text: str) -> bool:
    if not isinstance(ip_text, str) or not ip_text:
        return False
    clean_ip = ip_text.strip().strip("[]").split("%", 1)[0].strip("[]")
    try:
        ip_obj = ipaddress.ip_address(clean_ip)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
    except ValueError:
        return False
    return bool(
        ip_obj.is_global
        and not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
        )
    )


def _lookup_proc_name(pid: int | None, cache: dict[int, str]) -> str:
    if not pid or pid <= 0:
        return ""
    if pid in cache:
        return cache[pid]
    try:
        name = psutil.Process(pid).name() or ""
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        name = ""
    cache[pid] = name
    return name


def _parse_addr_port(addr_text: str) -> tuple[str, int]:
    cleaned = addr_text.strip()
    if not cleaned or cleaned in ("*", "*:*"):
        return "*", 0
    if cleaned.startswith("["):
        # [::1]:443
        end_idx = cleaned.rfind("]:")
        if end_idx != -1:
            ip_part = cleaned[1:end_idx]
            try:
                return ip_part, int(cleaned[end_idx + 2 :])
            except ValueError:
                return ip_part, 0
    idx = cleaned.rfind(":")
    if idx != -1:
        ip_part = cleaned[:idx].strip("[]")
        port_part = cleaned[idx + 1 :]
        if port_part == "*":
            return ip_part, 0
        try:
            return ip_part, int(port_part)
        except ValueError:
            return ip_part, 0
    return cleaned, 0


def _fallback_ss_connections(cmd: list[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Read-only `ss` fallback (supports unprivileged `ss -tunp` or sudoers `op_ports.sh`)."""
    listening: list[dict[str, Any]] = []
    established: list[dict[str, Any]] = []
    proc = subprocess.run(  # nosec B603 B607
        cmd or ["ss", "-tunp"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=2.5,
    )
    if proc.returncode != 0:
        return listening, established
    for line in (proc.stdout or "").splitlines()[1:]:
        parts = line.split(None, 5)
        if len(parts) < 5:
            continue
        proto, state, _rq, _sq, local_raw = parts[:5]
        rest = parts[5] if len(parts) > 5 else ""
        # Handle `ss -ltnp` output where first column is State (`LISTEN`) without Netid prefix.
        if proto.upper() in ("LISTEN", "ESTAB", "ESTABLISHED", "UNCONN", "TIME-WAIT", "SYN-SENT", "CLOSE-WAIT"):
            state = proto
            proto = "tcp"
            local_raw = parts[3]
            remote_raw = parts[4].split(None, 1)[0]
        else:
            rest_parts = rest.split(None, 1)
            remote_raw = rest_parts[0] if rest_parts else ""
        local_ip, local_port = _parse_addr_port(local_raw)
        remote_ip, remote_port = _parse_addr_port(remote_raw)
        pid_match = re.search(r'"([^"]+)"\s*,\s*pid=(\d+)', line)
        proc_name = pid_match.group(1) if pid_match else ""
        pid = int(pid_match.group(2)) if pid_match else None
        if state.upper() in ("LISTEN", "UNCONN") or remote_port == 0:
            listening.append({
                "proto": proto.lower(),
                "local_ip": local_ip,
                "local_port": local_port,
                "pid": pid,
                "process_name": proc_name,
            })
        elif state.upper() in ("ESTAB", "ESTABLISHED"):
            established.append({
                "proto": proto.lower(),
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "pid": pid,
                "process_name": proc_name,
                "is_external_ip": _is_external_ip(remote_ip),
            })
    return listening, established


def inspect_network(args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read-only inet socket inspection via `psutil.net_connections` (`ss` / `op_ports.sh` fallback)."""
    params = args if isinstance(args, dict) else {}
    kind_raw = str(params.get("kind") or "all").strip().lower()
    kind = kind_raw if kind_raw in ("all", "listening", "established") else "all"
    limit = _clamp_int(params.get("limit"), default=30, min_v=1, max_v=50)

    listening: list[dict[str, Any]] = []
    established: list[dict[str, Any]] = []
    proc_cache: dict[int, str] = {}

    try:
        conns = psutil.net_connections(kind="inet")
        for conn in conns:
            proto = "udp" if conn.type == socket.SOCK_DGRAM else "tcp"
            laddr = conn.laddr
            raddr = conn.raddr
            local_ip = str(laddr.ip if hasattr(laddr, "ip") else laddr[0]) if laddr else ""
            local_port = int(laddr.port if hasattr(laddr, "port") else laddr[1]) if laddr else 0
            pid = int(conn.pid) if conn.pid is not None else None
            proc_name = _lookup_proc_name(pid, proc_cache)

            status = str(conn.status or "").upper()
            if status == "LISTEN" or (proto == "udp" and not raddr):
                listening.append({
                    "proto": proto,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "pid": pid,
                    "process_name": proc_name,
                })
            elif status == "ESTABLISHED" and raddr:
                remote_ip = str((raddr.ip if hasattr(raddr, "ip") else raddr[0]) or "")
                remote_port = int((raddr.port if hasattr(raddr, "port") else raddr[1]) or 0)
                established.append({
                    "proto": proto,
                    "local_ip": local_ip,
                    "local_port": local_port,
                    "remote_ip": remote_ip,
                    "remote_port": remote_port,
                    "pid": pid,
                    "process_name": proc_name,
                    "is_external_ip": _is_external_ip(remote_ip),
                })

        # Unprivileged Linux psutil returns pid=None without AccessDenied; enrich listening PIDs via op_ports.sh when available.
        if (
            os.geteuid() != 0
            and listening
            and any(entry.get("pid") is None for entry in listening)
            and os.path.isfile(SUDOERS_OP_PORTS_PATH)
        ):
            try:
                privileged_listening, _ = _fallback_ss_connections(
                    ["sudo", "-n", SUDOERS_OP_PORTS_PATH]
                )
                pid_map = {
                    (c.get("local_ip"), c.get("local_port")): (c.get("pid"), c.get("process_name"))
                    for c in privileged_listening
                    if c.get("pid") is not None
                }
                port_map = {
                    c.get("local_port"): (c.get("pid"), c.get("process_name"))
                    for c in privileged_listening
                    if c.get("pid") is not None
                }
                for entry in listening:
                    if entry.get("pid") is None:
                        hit = pid_map.get((entry.get("local_ip"), entry.get("local_port"))) or port_map.get(entry.get("local_port"))
                        if hit:
                            entry["pid"], entry["process_name"] = hit[0], hit[1] or entry.get("process_name") or ""
            except (subprocess.SubprocessError, OSError, ValueError) as exc:
                logger.debug("op_ports_fallback_failed", error=str(exc))
    except psutil.AccessDenied:
        try:
            cmd = (
                ["sudo", "-n", SUDOERS_OP_PORTS_PATH]
                if (os.geteuid() != 0 and os.path.isfile(SUDOERS_OP_PORTS_PATH))
                else ["ss", "-tunp"]
            )
            listening, established = _fallback_ss_connections(cmd)
        except Exception:
            listening, established = [], []
    except Exception:
        listening, established = [], []

    limited_pids = any(c.get("pid") is None for c in listening + established)
    data: dict[str, Any] = {"kind": kind, "limited_by_permissions": limited_pids}
    if kind in ("all", "listening"):
        data["listening"] = listening[:limit]
    if kind in ("all", "established"):
        # Sort external connections first so suspicious C2 outbound sockets stay visible under limit
        established.sort(key=lambda c: (not bool(c.get("is_external_ip")), c.get("remote_port", 0)))
        data["established"] = established[:limit]
    return {"ok": True, "data": data}


def _safe_open_read_bounded(
    file_path: str,
    allowed_roots: tuple[str, ...],
    *,
    max_bytes: int = _MAX_PERSISTENCE_FILE_BYTES,
) -> tuple[str | None, float | None]:
    """Read regular files strictly confined to `allowed_roots`; never follow outside symlinks."""
    base_name = os.path.basename(file_path)
    if _SENSITIVE_FILENAME_RE.search(base_name):
        return None, None
    try:
        if os.path.islink(file_path):
            resolved = os.path.realpath(file_path)
            if _SENSITIVE_FILENAME_RE.search(os.path.basename(resolved)):
                return None, None
            resolved_roots = tuple(os.path.realpath(r) for r in allowed_roots)
            if not any(resolved == rr or resolved.startswith(rr.rstrip("/") + "/") for rr in resolved_roots):
                return None, None
        st = os.lstat(file_path)
        if stat.S_ISLNK(st.st_mode):
            st_target = os.stat(file_path)
            if not stat.S_ISREG(st_target.st_mode):
                return None, None
            mtime = float(st_target.st_mtime)
        elif stat.S_ISREG(st.st_mode):
            mtime = float(st.st_mtime)
        else:
            return None, None

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(file_path, flags)
        except OSError:
            # Allow in-root symlinks already validated above while still requiring O_NOFOLLOW on resolved target.
            resolved = os.path.realpath(file_path)
            resolved_roots = tuple(os.path.realpath(r) for r in allowed_roots)
            if not any(resolved == rr or resolved.startswith(rr.rstrip("/") + "/") for rr in resolved_roots):
                return None, None
            fd = os.open(resolved, flags)
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(max_bytes), mtime
    except (OSError, ValueError):
        return None, None


def _extract_ssh_key_comment(line: str) -> str:
    """Extract only trailing key comment after `<key-type> <base64-blob>`, ignoring OpenSSH options."""
    tokens = line.split()
    for idx, tok in enumerate(tokens):
        if tok in _SSH_KEY_TYPES and idx + 2 < len(tokens):
            return " ".join(tokens[idx + 2 :])
    return ""


def inspect_persistence(args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read-only inspection of cron jobs, recent systemd units, and SSH authorized_keys metadata."""
    params = args if isinstance(args, dict) else {}
    recent_hours = _clamp_int(params.get("recent_hours"), default=24, min_v=1, max_v=168)
    cutoff_ts = datetime.now(timezone.utc).timestamp() - (recent_hours * 3600)

    cron_entries: list[dict[str, str]] = []
    cron_sources: list[tuple[str, tuple[str, ...]]] = []
    skipped_paths_count = 0

    if os.path.exists(ETC_CRONTAB_PATH):
        cron_sources.append((ETC_CRONTAB_PATH, (os.path.dirname(ETC_CRONTAB_PATH),)))

    for cron_dir in (ETC_CRON_D_DIR, SPOOL_CRON_DIR):
        try:
            if os.path.isdir(cron_dir):
                for name in sorted(os.listdir(cron_dir))[:60]:
                    if name.startswith(".") or _SENSITIVE_FILENAME_RE.search(name):
                        continue
                    cron_sources.append((os.path.join(cron_dir, name), (cron_dir,)))
        except PermissionError:
            skipped_paths_count += 1
            continue
        except OSError:
            continue

    for path, roots in cron_sources:
        content, _mtime = _safe_open_read_bounded(path, roots)
        if content is None:
            if os.path.exists(path):
                skipped_paths_count += 1
            continue
        if not content:
            continue
        for raw_line in content.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            cron_entries.append({
                "source": path,
                "line": scrub_diag_text(stripped, max_chars=_MAX_LINE_CHARS),
            })
            if len(cron_entries) >= 80:
                break
        if len(cron_entries) >= 80:
            break

    recent_systemd_units: list[dict[str, Any]] = []
    unit_exts = (".service", ".timer", ".socket", ".path", ".mount")
    try:
        if os.path.isdir(SYSTEMD_SYSTEM_DIR):
            for name in sorted(os.listdir(SYSTEMD_SYSTEM_DIR)):
                if not name.endswith(unit_exts):
                    continue
                unit_path = os.path.join(SYSTEMD_SYSTEM_DIR, name)
                content, mtime = _safe_open_read_bounded(unit_path, (SYSTEMD_SYSTEM_DIR,))
                if content is None or mtime is None or mtime < cutoff_ts:
                    continue
                exec_starts: list[str] = []
                for line in content.splitlines():
                    sline = line.strip()
                    if sline.startswith("ExecStart="):
                        exec_starts.append(scrub_diag_text(sline, max_chars=_MAX_LINE_CHARS))
                recent_systemd_units.append({
                    "unit": name,
                    "mtime": datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
                    "exec_start": " | ".join(exec_starts)[:_MAX_LINE_CHARS],
                })
                if len(recent_systemd_units) >= 40:
                    break
    except PermissionError:
        skipped_paths_count += 1
    except OSError:
        pass

    ssh_authorized_keys: list[dict[str, Any]] = []
    auth_key_candidates: list[tuple[str, tuple[str, ...]]] = [
        (ROOT_SSH_AUTH_KEYS, (os.path.dirname(ROOT_SSH_AUTH_KEYS),)),
    ]
    if os.path.isdir(os.path.dirname(ROOT_SSH_AUTH_KEYS)) and not os.access(os.path.dirname(ROOT_SSH_AUTH_KEYS), os.R_OK | os.X_OK):
        skipped_paths_count += 1
    try:
        if os.path.isdir(HOME_ROOT_DIR):
            for user_dir in sorted(os.listdir(HOME_ROOT_DIR))[:50]:
                ssh_dir = os.path.join(HOME_ROOT_DIR, user_dir, ".ssh")
                if os.path.isdir(ssh_dir) and not os.access(ssh_dir, os.R_OK | os.X_OK):
                    skipped_paths_count += 1
                    continue
                ak_path = os.path.join(ssh_dir, "authorized_keys")
                auth_key_candidates.append((ak_path, (ssh_dir,)))
    except PermissionError:
        skipped_paths_count += 1
    except OSError:
        pass

    for ak_path, roots in auth_key_candidates:
        if not os.path.exists(ak_path):
            continue
        content, mtime = _safe_open_read_bounded(ak_path, roots)
        if content is None or mtime is None:
            skipped_paths_count += 1
            continue
        key_count = 0
        comments: list[str] = []
        for raw_line in content.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            key_count += 1
            raw_comment = _extract_ssh_key_comment(line)
            if raw_comment:
                comment_clean = scrub_diag_text(raw_comment, max_chars=_MAX_KEY_COMMENT_CHARS)
                if comment_clean:
                    comments.append(comment_clean)
        ssh_authorized_keys.append({
            "path": ak_path,
            "key_count": key_count,
            "mtime": datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat(),
            "key_comments_redacted": comments[:20],
        })

    return {
        "ok": True,
        "data": {
            "recent_hours": recent_hours,
            "cron_entries": cron_entries,
            "recent_systemd_units": recent_systemd_units,
            "ssh_authorized_keys": ssh_authorized_keys,
            "limited_by_permissions": skipped_paths_count > 0,
            "skipped_paths_count": skipped_paths_count,
        },
    }


def _strip_empty_journal_banner(text: str) -> str:
    """Remove journalctl's synthetic `-- No entries --` placeholder lines."""
    lines = [ln for ln in (text or "").splitlines() if ln.strip() != "-- No entries --"]
    return "\n".join(lines).strip()


async def inspect_journal(args: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read-only `journalctl` query for an allowlist-regex-validated systemd unit."""
    params = args if isinstance(args, dict) else {}
    unit = str(params.get("unit") or "").strip()
    if not unit or "\x00" in unit or "/" in unit or unit.startswith("-") or not _SYSTEMD_UNIT_RE.match(unit):
        return {
            "ok": False,
            "error_code": "INVALID_UNIT",
            "error": "Invalid systemd unit name for inspect_journal.",
        }

    lines = _clamp_int(params.get("lines"), default=40, min_v=1, max_v=100)
    priority_raw = params.get("priority")
    priority: str | None = None
    if priority_raw is not None and str(priority_raw).strip() != "":
        priority = str(priority_raw).strip().lower()
        if priority not in _ALLOWED_JOURNAL_PRIORITIES:
            return {
                "ok": False,
                "error_code": "INVALID_PRIORITY",
                "error": "Invalid journal priority; allowed: err, warning, info.",
            }

    since_hours = _clamp_int(params.get("since_hours"), default=6, min_v=1, max_v=72)
    cmd = [
        "journalctl",
        "-u",
        unit,
        "-n",
        str(lines),
        f"--since=-{since_hours} hours",
        "--no-pager",
        "--output=short-iso",
    ]
    if priority is not None:
        cmd.extend(["-p", priority])

    budget_s = max(0.001, float(DIAG_OP_TIMEOUT_SECONDS))
    deadline = time.monotonic() + budget_s

    proc: asyncio.subprocess.Process | None = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=max(0.001, deadline - time.monotonic()),
        )
    except asyncio.TimeoutError:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await proc.wait()
            except OSError:
                return {
                    "ok": False,
                    "error_code": "TIMEOUT",
                    "error": f"journalctl timed out after {DIAG_OP_TIMEOUT_SECONDS:.1f}s",
                }
        return {
            "ok": False,
            "error_code": "TIMEOUT",
            "error": f"journalctl timed out after {DIAG_OP_TIMEOUT_SECONDS:.1f}s",
        }
    except FileNotFoundError:
        return {
            "ok": False,
            "error_code": "NOT_AVAILABLE",
            "error": "journalctl binary is not available on this host",
        }
    except Exception as exc:
        return {
            "ok": False,
            "error_code": "EXEC_ERROR",
            "error": scrub_diag_text(str(exc), max_chars=240),
        }

    raw_out = (stdout_b or b"").decode("utf-8", errors="replace")
    raw_err = (stderr_b or b"").decode("utf-8", errors="replace")
    lower_err = raw_err.lower()
    meaningful_out = _strip_empty_journal_banner(raw_out)
    used_sudo_wrapper = False
    if (
        (proc.returncode != 0 or not meaningful_out)
        and os.geteuid() != 0
        and os.path.isfile(SUDOERS_OP_JOURNALCTL_PATH)
        and (
            not meaningful_out
            or "permission" in lower_err
            or "insufficient permissions" in lower_err
            or "no journal files were opened" in lower_err
        )
    ):
        remaining_fb = deadline - time.monotonic()
        if remaining_fb <= 0.05:
            return {
                "ok": False,
                "error_code": "TIMEOUT",
                "error": f"journalctl timed out after {DIAG_OP_TIMEOUT_SECONDS:.1f}s",
            }
        fb_proc: asyncio.subprocess.Process | None = None
        try:
            fb_cmd = ["sudo", "-n", SUDOERS_OP_JOURNALCTL_PATH, unit, str(lines)]
            if priority is not None:
                fb_cmd.append(priority)
            fb_proc = await asyncio.create_subprocess_exec(
                *fb_cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            fb_out_b, fb_err_b = await asyncio.wait_for(
                fb_proc.communicate(),
                timeout=remaining_fb,
            )
            if fb_proc.returncode == 0:
                raw_out = (fb_out_b or b"").decode("utf-8", errors="replace")
                raw_err = (fb_err_b or b"").decode("utf-8", errors="replace")
                meaningful_out = _strip_empty_journal_banner(raw_out)
                proc = fb_proc
                used_sudo_wrapper = True
        except asyncio.TimeoutError:
            if fb_proc is not None and fb_proc.returncode is None:
                try:
                    fb_proc.kill()
                    await fb_proc.wait()
                except OSError:
                    pass
            return {
                "ok": False,
                "error_code": "TIMEOUT",
                "error": f"journalctl timed out after {DIAG_OP_TIMEOUT_SECONDS:.1f}s",
            }
        except Exception:
            if fb_proc is not None and fb_proc.returncode is None:
                try:
                    fb_proc.kill()
                    await fb_proc.wait()
                except OSError:
                    pass

    if proc.returncode != 0 and not meaningful_out:
        return {
            "ok": False,
            "error_code": "JOURNAL_FAILED",
            "error": scrub_diag_text(raw_err.strip() or f"journalctl exited with {proc.returncode}", max_chars=240),
        }

    scrubbed = scrub_diag_text(meaningful_out)
    bounded_out = _truncate_utf8_tail_clean(scrubbed, MAX_JOURNAL_OUTPUT_BYTES)
    lines_returned = len(bounded_out.splitlines()) if bounded_out else 0
    return {
        "ok": True,
        "data": {
            "unit": unit,
            "lines_returned": lines_returned,
            "output": bounded_out,
            **({"sudo_wrapper": True} if used_sudo_wrapper else {}),
        },
    }
