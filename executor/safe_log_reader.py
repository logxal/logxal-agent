"""
Logxal Agent — Canonical, Symlink-Safe, Bounded Reverse-EOF Log Reader

Prevents:
- Symlink / TOCTOU reads of `/etc/logxal/config.env`, `.env`, SSH keys, or `/etc/shadow`
- Kernel cgroup OOM-kills (`MemoryMax=64M`) when tailing multi-GB log files
- OS page-cache thrashing via `posix_fadvise(POSIX_FADV_DONTNEED)`
- Unredacted secret exfiltration (runs `utils.redactor.scrub_secrets`)
"""

from __future__ import annotations

import os
import re
import stat
import time
from typing import Iterable

from utils.redactor import scrub_secrets

DEFAULT_MAX_SCAN_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024
CHUNK_BYTES = 64 * 1024
DEFAULT_READ_TIMEOUT_S = 1.5

ALLOWED_LOG_PREFIXES = (
    "/var/log/",
    "/opt/logxal-apps/",
)

_DEFAULT_SYSTEM_LOGS = frozenset({
    "/var/log/syslog",
    "/var/log/auth.log",
    "/var/log/messages",
    "/var/log/ufw.log",
    "/var/log/nginx/error.log",
    "/var/log/nginx/access.log",
})

_DENIED_PREFIXES = (
    "/etc/logxal",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/proc",
    "/sys",
    "/dev",
    "/root",
)

_SENSITIVE_NAME_MARKERS = (
    ".env",
    "config.env",
    "secrets.",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
    "spool.db",
    ".db-",
    ".db.",
    ".sqlite-",
    ".sqlite.",
)

_SENSITIVE_EXTS = (
    ".age", ".key", ".pem", ".p12", ".pfx",
    ".db", ".db-wal", ".db-shm", ".db-journal",
    ".sqlite", ".sqlite-wal", ".sqlite-shm", ".sqlite-journal",
    ".sqlite3", ".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal",
    ".corrupt",
)

_SEVERITY_PATTERNS: dict[str, re.Pattern[str]] = {
    "error": re.compile(r"(?:^|[^a-z0-9_])(error|err|exception|traceback|fatal|crit|critical|panic|emerg)(?:$|[^a-z0-9_])", re.IGNORECASE),
    "warning": re.compile(r"(?:^|[^a-z0-9_])(warn|warning|error|err|exception|traceback|fatal|crit|critical|emerg)(?:$|[^a-z0-9_])", re.IGNORECASE),
    "critical": re.compile(r"(?:^|[^a-z0-9_])(fatal|crit|critical|emerg|panic|oom|killed process)(?:$|[^a-z0-9_])", re.IGNORECASE),
}


def _truncate_utf8_tail_clean(text: str, max_bytes: int) -> str:
    """Keep the trailing `max_bytes` of UTF-8 text without returning a corrupted leading partial line."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    sliced = encoded[-max_bytes:].decode("utf-8", errors="ignore")
    nl = sliced.find("\n")
    if nl != -1 and nl + 1 < len(sliced):
        return sliced[nl + 1:]
    return sliced


def is_sensitive_log_path_denied(norm_path: str) -> bool:
    """Return True if normalized POSIX path points at credential/config/system secrets."""
    lower = norm_path.lower()
    for denied in _DENIED_PREFIXES:
        if lower == denied or lower.startswith(denied + "/"):
            return True
    if "/.ssh/" in lower or lower.endswith("/.ssh"):
        return True
    base = os.path.basename(lower)
    if base in (".env", "config.env") or base.startswith(".env."):
        return True
    if any(marker in base for marker in _SENSITIVE_NAME_MARKERS):
        return True
    if any(base.endswith(ext) for ext in _SENSITIVE_EXTS):
        return True
    return False


def expand_log_paths(paths: Iterable[str], *, max_per_dir: int = 3) -> list[str]:
    """Expand trailing-'/' log directories into up to ``max_per_dir`` newest regular ``*.log`` files.

    Skips symlinks, compressed/numeric archives (``.gz``, ``.xz``, ``.1``), and
    sensitive files denied by :func:`is_sensitive_log_path_denied`. Explicit
    non-directory file paths are preserved in input order.
    """
    expanded: list[str] = []
    seen: set[str] = set()

    def _add(p: str) -> None:
        if p and p not in seen:
            seen.add(p)
            expanded.append(p)

    for raw in paths or ():
        if not isinstance(raw, str):
            continue
        candidate = raw.strip()
        if not candidate:
            continue
        clean_dir = candidate.rstrip("/")
        if candidate.endswith("/") or (clean_dir and os.path.isdir(clean_dir) and not os.path.islink(clean_dir)):
            if not clean_dir or os.path.islink(clean_dir) or not os.path.isdir(clean_dir):
                continue
            matches: list[tuple[float, str, str]] = []
            try:
                with os.scandir(clean_dir) as it:
                    for entry in it:
                        try:
                            if not entry.name.endswith(".log"):
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                            if is_sensitive_log_path_denied(entry.path):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            matches.append((float(st.st_mtime), entry.name, entry.path))
                        except OSError:
                            continue
            except OSError:
                continue
            matches.sort(key=lambda item: (-item[0], item[1]))
            for _mtime, _name, path in matches[:max_per_dir]:
                _add(path)
        else:
            _add(candidate)

    return expanded


def normalize_and_validate_log_path(
    raw_path: str,
    watched_paths: Iterable[str] = (),
    *,
    require_watched_membership: bool = False,
) -> tuple[bool, str, str]:
    """Validate lexical and host-policy containment for reading a log file."""
    if not isinstance(raw_path, str) or not raw_path or "\x00" in raw_path or any(c.isspace() for c in raw_path):
        return False, "", f"Invalid log path syntax: {raw_path!r}"
    if not raw_path.startswith("/"):
        return False, "", f"Log path must be absolute: {raw_path}"

    segments = [seg for seg in raw_path.split("/") if seg != ""]
    if ".." in segments or "." in segments:
        return False, "", f"Path traversal not permitted in log path: {raw_path}"
    norm = "/" + "/".join(segments) if segments else "/"

    if is_sensitive_log_path_denied(norm):
        return False, "", f"Access to sensitive file denied: {norm}"

    if not any(norm.startswith(prefix) for prefix in ALLOWED_LOG_PREFIXES):
        return False, "", f"Log path outside allowed directories (/var/log/ or /opt/logxal-apps/): {norm}"

    # Under /opt/logxal-apps/, only allow explicit log files or .../logs/... files
    if norm.startswith("/opt/logxal-apps/"):
        if "/logs/" not in norm and not norm.endswith(".log"):
            return False, "", f"Non-log file inside /opt/logxal-apps/ cannot be tailed: {norm}"

    watched_norm: set[str] = set(_DEFAULT_SYSTEM_LOGS)
    for wp in watched_paths or ():
        if isinstance(wp, str) and wp.startswith("/") and ".." not in wp and " " not in wp:
            wp_norm = "/" + "/".join(s for s in wp.split("/") if s)
            if not is_sensitive_log_path_denied(wp_norm):
                watched_norm.add(wp_norm)

    if require_watched_membership and norm not in watched_norm:
        return False, "", f"Log path is not in configured watched_log_paths: {norm}"

    # Physical host symlink & canonical realpath check (when path exists locally)
    try:
        if os.path.islink(norm):
            return False, "", f"Symlink log targets are rejected: {norm}"
        if os.path.exists(norm):
            real = os.path.realpath(norm)
            if is_sensitive_log_path_denied(real) or not any(real.startswith(prefix) for prefix in ALLOWED_LOG_PREFIXES):
                return False, "", f"Resolved path escapes allowed log directories: {norm}"
            if real.startswith("/opt/logxal-apps/") and ("/logs/" not in real and not real.endswith(".log")):
                return False, "", f"Resolved path inside /opt/logxal-apps/ is not a log file: {norm}"
            return True, real, ""
    except OSError:
        pass

    return True, norm, ""


def read_safe_log_tail(
    raw_path: str,
    *,
    lines: int = 50,
    watched_paths: Iterable[str] = (),
    require_watched_membership: bool = False,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    timeout_s: float = DEFAULT_READ_TIMEOUT_S,
) -> tuple[bool, str, str]:
    """Read the last `lines` of a verified log file via bounded reverse-EOF chunks.

    Returns `(ok, content_or_empty, error_or_empty)`.
    """
    ok, resolved_path, reason = normalize_and_validate_log_path(
        raw_path,
        watched_paths,
        require_watched_membership=require_watched_membership,
    )
    if not ok:
        return False, "", reason

    target_lines = max(1, min(int(lines), 200))
    deadline = time.monotonic() + max(0.2, float(timeout_s))
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    fd = -1
    try:
        fd = os.open(resolved_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, "", f"Target path is not a regular file: {raw_path}"

        file_size = st.st_size
        if file_size == 0:
            return True, "", ""

        scan_limit = min(file_size, max_scan_bytes)
        pos = file_size
        scanned = 0
        chunks: list[bytes] = []
        newline_count = 0

        while pos > 0 and scanned < scan_limit and newline_count <= target_lines:
            if time.monotonic() > deadline:
                break
            read_size = min(CHUNK_BYTES, pos, scan_limit - scanned)
            pos -= read_size
            os.lseek(fd, pos, os.SEEK_SET)
            buf = os.read(fd, read_size)
            if not buf:
                break
            chunks.append(buf)
            scanned += len(buf)
            newline_count += buf.count(b"\n")

        fadvise = getattr(os, "posix_fadvise", None)
        fadv_dontneed = getattr(os, "POSIX_FADV_DONTNEED", None)
        if fadvise is not None and fadv_dontneed is not None:
            try:
                fadvise(fd, max(0, file_size - scanned), scanned, fadv_dontneed)
            except OSError:
                pass

        raw_bytes = b"".join(reversed(chunks))
        chunks.clear()
        # If scan stopped mid-file, discard the leading partial line fragment
        if pos > 0:
            first_nl = raw_bytes.find(b"\n")
            if first_nl != -1:
                raw_bytes = raw_bytes[first_nl + 1:]

        text = raw_bytes.decode("utf-8", errors="replace")
        del raw_bytes
        all_lines = text.splitlines()
        del text
        tail_text = "\n".join(all_lines[-target_lines:])
        scrubbed = scrub_secrets(tail_text)
        scrubbed = _truncate_utf8_tail_clean(scrubbed, max_output_bytes)
        return True, scrubbed, ""
    except OSError as exc:
        return False, "", f"Unable to read log file: {exc.strerror or exc}"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def search_safe_log(
    raw_path: str,
    *,
    query: str = "",
    severity: str | None = None,
    lines: int = 100,
    watched_paths: Iterable[str] = (),
    require_watched_membership: bool = False,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    timeout_s: float = DEFAULT_READ_TIMEOUT_S,
) -> tuple[bool, str, str]:
    """Bounded reverse-EOF literal substring/severity log search (zero regex/ReDoS).

    Reads at most `max_scan_bytes` (default 2 MB) from EOF via `O_NOFOLLOW`, drops OS
    page cache via `posix_fadvise`, filters lines using case-insensitive literal matching,
    scrubs secrets, and caps output at `max_output_bytes` (default 16 KB).
    """
    ok, resolved_path, reason = normalize_and_validate_log_path(
        raw_path,
        watched_paths,
        require_watched_membership=require_watched_membership,
    )
    if not ok:
        return False, "", reason

    target_lines = max(1, min(int(lines), 100))
    needle = (query or "").strip().lower()
    sev_key = (severity or "").strip().lower()
    sev_pattern = _SEVERITY_PATTERNS.get(sev_key) if sev_key else None
    deadline = time.monotonic() + max(0.2, float(timeout_s))
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    fd = -1
    try:
        fd = os.open(resolved_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, "", f"Target path is not a regular file: {raw_path}"

        file_size = st.st_size
        if file_size == 0:
            return True, "", ""

        scan_limit = min(file_size, max_scan_bytes)
        pos = file_size
        scanned = 0
        chunks: list[bytes] = []

        while pos > 0 and scanned < scan_limit:
            if time.monotonic() > deadline:
                break
            read_size = min(CHUNK_BYTES, pos, scan_limit - scanned)
            pos -= read_size
            os.lseek(fd, pos, os.SEEK_SET)
            buf = os.read(fd, read_size)
            if not buf:
                break
            chunks.append(buf)
            scanned += len(buf)

        fadvise = getattr(os, "posix_fadvise", None)
        fadv_dontneed = getattr(os, "POSIX_FADV_DONTNEED", None)
        if fadvise is not None and fadv_dontneed is not None:
            try:
                fadvise(fd, max(0, file_size - scanned), scanned, fadv_dontneed)
            except OSError:
                pass

        raw_bytes = b"".join(reversed(chunks))
        chunks.clear()
        if pos > 0:
            first_nl = raw_bytes.find(b"\n")
            if first_nl != -1:
                raw_bytes = raw_bytes[first_nl + 1:]

        matched: list[str] = []
        for raw_line in raw_bytes.splitlines():
            line = raw_line.decode("utf-8", errors="replace")
            low = line.lower()
            if needle and needle not in low:
                continue
            if sev_pattern is not None and not sev_pattern.search(low):
                continue
            matched.append(line)
        del raw_bytes

        result_text = "\n".join(matched[-target_lines:])
        scrubbed = scrub_secrets(result_text)
        scrubbed = _truncate_utf8_tail_clean(scrubbed, max_output_bytes)
        return True, scrubbed, ""
    except OSError as exc:
        return False, "", f"Unable to read log file: {exc.strerror or exc}"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
