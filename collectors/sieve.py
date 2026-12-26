"""
logxal Agent — Log Sieve (Regex Signal Filter)

Runs between the watchdog fire event and the backend incident call.
Receives raw log lines, applies two-pass filtering:
  Pass 1: Discard routine/noise lines (HTTP access, INFO/DEBUG, PHP Deprecated, empty)
  Pass 2: Extract failure signal lines (errors, stack traces, OOM, connection failures)

If no signal is found, the pipeline halts entirely — no backend call, no LLM call.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional


# --- SieveResult ---

@dataclass
class SieveResult:
    has_signal: bool
    filtered_lines: list[str]
    log_source: str             # Path(filepath).name — e.g. "error.log", "app.log"
    detected_severity: str      # "critical" | "warning" | "info" | "unknown"
    detected_exit_code: Optional[str]
    timestamp_first_error: Optional[str]
    detected_at: datetime       # Set FIRST, before any processing


# --- Pass 1: Discard patterns (noise lines) ---

# Anchored Apache/Nginx Combined/Common HTTP access log line:
#   <ip/host> <ident> <user> [<timestamp>] "<METHOD> <path> HTTP/..." <status> ...
# Anchoring at ^ prevents Nginx error.log ('2025/08/12 ... [error] ... request: "GET /..."')
# and Roundcube ('[date] DB Error ... (GET /cpsess...)') from being misclassified as access logs,
# AND prevents scanner URLs like 'GET /error.php HTTP/1.1" 404' from triggering false alerts!
_ACCESS_LOG_LINE_RE = re.compile(
    r'^\S+\s+\S+\s+\S+\s+\[[^\]]+\]\s+"(?:GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+',
    re.IGNORECASE,
)
_HTTP_METHOD_PATTERN = re.compile(r"\b(?:GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)\s+/", re.IGNORECASE)
_HTTP_5XX_QUICK = re.compile(r'(?:"\s+|HTTP/1\.[01]"?\s+|HTTP/2(?:\.0)?"?\s+)5\d{2}\b')
_ROUTINE_SEVERITY_PATTERN = re.compile(
    r"(?:^|[\s:\[\(])(?:INFO|DEBUG|NOTICE)(?:$|[\s:\]\)])",
    re.IGNORECASE,
)
_PHP_DEPRECATED_PATTERN = re.compile(r"\bPHP\s+(?:Deprecated|Notice):", re.IGNORECASE)

# Explicit error markers that prevent a non-access-log line containing "GET /" or "POST /"
# (e.g. Nginx error.log 'request: "GET /..."' or Roundcube 'DB Error ... (GET /cpsess...)')
# from being misclassified as a routine HTTP access log line.
_ERROR_OVERRIDE_PATTERN = re.compile(
    r"\[(?:error|emerg|crit|alert|warn)\]|"
    r"\b(?:ERROR|FATAL|CRIT(?:ICAL)?|EMERG|ALERT|DB Error|PHP Error|PHP Fatal|PHP Warning|Traceback|"
    r"TypeError|KeyError|ValueError|AttributeError|ImportError|ModuleNotFoundError|OperationalError|"
    r"ReferenceError|SyntaxError|UnhandledPromiseRejection|EADDRINUSE|ECONNREFUSED|ECONNRESET|panic:)\b|"
    r"[Cc]onnection refused|upstream timed out|no live upstreams|upstream prematurely closed|502 Bad Gateway|504 Gateway Time-out",
    re.IGNORECASE,
)

# Multi-line DEBUG header (e.g. Certbot dumping nginx.conf under DEBUG)
_DEBUG_HEADER_PATTERN = re.compile(r"(?:^|[\s:\[\(])DEBUG(?:$|[\s:\]\)])", re.IGNORECASE)
_COMMENT_ONLY_LINE = re.compile(r"^\s*#")

# Discard logxal-agent's own syslog/journal lines so backend restarts or unreachable
# dev hosts never trigger a self-inflicted incident + spool feedback storm.
_SELF_AGENT_SYSLOG_RE = re.compile(
    r"\blogxal-agent\[\d+\]:|"
    r'"event":\s*"[^"]+"\s*,\s*"logger":\s*"(?:agent|executor\.\w+|utils\.(?:ws_client|auth|spool)|'
    r'reporters\.(?:heartbeat|metrics|incidents)|'
    r'collectors\.(?:logs|sieve|system|processes|ports|stack_health|service_detector|security_runtime))"'
)

# When Logxal backend/worker/frontend run on the same host monitored by logxal-agent,
# ignore known non-fatal control-plane operational warnings and quota notices so the
# agent does not ingest its own telemetry/LLM-quota/race logs into infinite syslog loops.
# Anchored strictly to control-plane syslog process tags or structured loggers so untrusted
# app/web/auth logs cannot spoof suppression, and matching both JSON and ConsoleRenderer formats.
# Genuine crashes (FATAL, OOM, status=1/FAILURE, unhandled non-noise tracebacks) still pass through.
_SELF_CONTROL_PLANE_PROC_RE = re.compile(
    r"\blogxal-(?:backend|celery-fast|celery-long|celery-beat|frontend)(?:\[\d+\])?:|"
    r'"logger":\s*"(?:app\.|services\.|routers\.|worker\.|utils\.|models\.|schemas\.)[^"]+"'
)
_SELF_CONTROL_PLANE_EVENTS_RE = re.compile(
    r'(?:"event":\s*"|\bevent=|\]\s+)(?:incident_create_dedup_race|incident_created|'
    r'incident_auto_resolved|incident_deduplicated|incident_cooldown_suppressed|'
    r'agent_security_coverage_degraded|agent_hmac_not_enforced_in_production|'
    r'llm_call_failed|llm_provider_error|openrouter_error|openrouter_http_error|'
    r'all_llm_providers_failed|single_stage_diagnosis_failed|'
    r'autonomous_investigation_error|worker_pending_command_rejected_by_whitelist|'
    r'crypto_legacy_decrypt|diagnosis_task_memory_recall_failed|using_fallback_diagnosis)(?:"|\b)'
)

# Structured info/debug/notice lines with key="value" error fields (e.g. Go/logfmt/JSON dockerd)
_EXPLICIT_STRUCTURED_INFO_RE = re.compile(
    r'(?:^|\s)level=(?:info|debug|notice)\b|"level"\s*:\s*"(?:info|debug|notice)"',
    re.IGNORECASE,
)
_SEVERE_OVERRIDE_PATTERN = re.compile(
    r"\b(?:FATAL|CRIT(?:ICAL)?|EMERG|PANIC|OOMKilled|Traceback|Unhandled|Segmentation fault)\b|"
    r"Out of memory|Killed process|No space left on device|exit(?:ed)?\s+(?:with\s+)?code\s+[1-9]\d*",
    re.IGNORECASE,
)
_DOCKERD_BENIGN_INFO_RE = re.compile(
    r"\bdockerd\[\d+\]:.*\b(?:context canceled|graceful shutdown|grpc)\b",
    re.IGNORECASE,
)
_ROUTINE_SUDO_EXEC_RE = re.compile(
    r"\bsudo(?:\[\d+\])?:\s+\S+\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=\S+\s*;\s*COMMAND=",
    re.IGNORECASE,
)
_SUDO_SENSITIVE_RE = re.compile(
    r"incorrect password|authentication failure|NOT in sudoers|account expired|password expired|"
    r"(?:/usr/sbin/|/sbin/)?(?:useradd|adduser)\b",
    re.IGNORECASE,
)
_SELF_HELPER_UNIT_TRIGGER_RE = re.compile(
    r"sudoers-ops/op_(?:ufw|nginx_test|docker_readonly)\.sh|"
    r"\brun-u\d+\.service:\s+Main process exited,\s+code=exited,\s+status=120/n/a"
)
_HELPER_UNIT_ID_RE = re.compile(r"\b(run-u\d+\.service)\b")
_SYSLOG_RECORD_START_RE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
_SELF_PLATFORM_CONTINUATION_RE = re.compile(
    r"^(?:\s|$|Traceback \(most recent call last\):|sqlalchemy\.exc\.|\(?(?:asyncpg|psycopg2)\.|"
    r"DETAIL:\s+Key \(server_id, dedup_key\)=|\[SQL:\s|\[parameters:\s|\(Background on this error)"
)

# Transient single-line SSH pre-auth socket drops/scanners in auth.log/syslog.
# Actual brute-force bursts and compromises are detected separately by security_runtime.py.
_ROUTINE_SSHD_PREAUTH_NOISE_RE = re.compile(
    r"\bsshd\[\d+\]:\s+(?:"
    r"error:\s+kex_exchange_identification:|"
    r"error:\s+send_error:\s+write:\s+Connection reset by peer|"
    r"error:\s+Protocol major versions differ:|"
    r"padding error:.*\[preauth\]|"
    r"ssh_dispatch_run_fatal:.*\[preauth\]|"
    r"Unable to negotiate with\s+.*\[preauth\]|"
    r"Disconnected from invalid user\b|"
    r"banner exchange:.*Connection|"
    r"Connection (?:reset|closed) by (?:127\.0\.0\.1|::1)\s+port\s+\d+(?:\s+\[preauth\])?"
    r")",
    re.IGNORECASE,
)
_REDIS_OVERCOMMIT_ADVISORY_RE = re.compile(
    r"\bWARNING\s+Memory overcommit must be enabled!",
    re.IGNORECASE,
)
_INTERACTIVE_PSQL_NOISE_RE = re.compile(
    r"\bpostgres@\w+\s+ERROR:\s+(?:column\s+\"[^\"]+\"\s+does not exist|syntax error at or near|relation\s+\"[^\"]+\"\s+does not exist)",
    re.IGNORECASE,
)


def is_self_agent_log_line(line: str) -> bool:
    """Return True if a syslog/journal line was emitted by logxal-agent itself."""
    return bool(line and _SELF_AGENT_SYSLOG_RE.search(line))


def is_self_platform_noise_line(line: str) -> bool:
    """Return True if line is anchored non-fatal Logxal control-plane or helper-unit noise."""
    if not line:
        return False
    if _SELF_CONTROL_PLANE_PROC_RE.search(line) and (
        _SELF_CONTROL_PLANE_EVENTS_RE.search(line) or "uq_incidents_server_dedup_open" in line
    ):
        return True
    if "systemd[1]:" in line and _SELF_HELPER_UNIT_TRIGGER_RE.search(line):
        return True
    return False


def is_routine_sshd_preauth_noise(line: str) -> bool:
    """Return True if line is a benign single-line SSH pre-auth disconnect/scanner drop."""
    return bool(line and _ROUTINE_SSHD_PREAUTH_NOISE_RE.search(line))


def _should_discard(line: str) -> bool:
    """Return True if this line is routine noise and should be discarded."""
    stripped = line.strip()
    if not stripped:
        return True

    if is_self_agent_log_line(line):
        return True

    if is_self_platform_noise_line(line):
        return True

    if is_routine_sshd_preauth_noise(line):
        return True

    if _REDIS_OVERCOMMIT_ADVISORY_RE.search(line):
        return True

    if _INTERACTIVE_PSQL_NOISE_RE.search(line):
        return True

    # Fast-path O(1) anchored check for standard Apache/Nginx HTTP access logs:
    # Keep ONLY genuine 5xx responses (checked at the HTTP status position so '.200' IPs
    # never drop real 5xx errors, and '/error.php' 404 scanners never raise false alerts).
    if _ACCESS_LOG_LINE_RE.match(line):
        return not bool(_HTTP_5XX_QUICK.search(line))

    # Repetitive PHP Deprecated/Notice noise (99%+ of real cPanel/PHP logs)
    if _PHP_DEPRECATED_PATTERN.search(line):
        return True

    # Standalone config/script comment lines (e.g. '# redirect server error pages to /50x.html')
    if _COMMENT_ONLY_LINE.match(line):
        return True

    # Non-standard HTTP access lines (e.g. Uvicorn/WebDAV): ONLY classify as access noise
    # when the line does NOT already carry an explicit error marker.
    if _HTTP_METHOD_PATTERN.search(line) and not _ERROR_OVERRIDE_PATTERN.search(line):
        if _HTTP_5XX_QUICK.search(line):
            return False  # Keep 5xx lines
        return True

    # Routine sudo command audit lines (`sudo: user : TTY=... ; COMMAND=...`) unless auth/policy failure or user creation
    if _ROUTINE_SUDO_EXEC_RE.search(line) and not _SUDO_SENSITIVE_RE.search(line):
        return True

    # Explicit structured logfmt/JSON info/debug/notice lines (avoid matching error="..." field keys as ERROR)
    if (
        (_EXPLICIT_STRUCTURED_INFO_RE.search(line) or _DOCKERD_BENIGN_INFO_RE.search(line))
        and not _SEVERE_OVERRIDE_PATTERN.search(line)
    ):
        return True

    # Routine severity labels (INFO/DEBUG/NOTICE) unless overridden by fatal/error
    if _ROUTINE_SEVERITY_PATTERN.search(line) and not _ERROR_OVERRIDE_PATTERN.search(line):
        return True

    return False


# --- Pass 2: Extract patterns (failure signals) ---

CONNECTION_FAILURE_PATTERN = re.compile(
    r"[Cc]onnection refused|upstream timed out|no live upstreams|upstream prematurely closed|ECONNREFUSED|ECONNRESET",
)

_OOM_PATTERN = re.compile(
    r"[Oo]ut of [Mm]emory|Killed process|JavaScript heap out of memory|OOM killer|oom-kill|OOMKilled|Cannot allocate memory",
)

_SYSTEM_CRITICAL_PATTERN = re.compile(
    r"kernel panic|segfault|Segmentation fault|No space left on device|disk full|"
    r"Assertion failure|TRAP:\s*failed Assert|abnormal database system shutdown",
    re.IGNORECASE,
)

_BENIGN_ERROR_WORD_NOISE_RE = re.compile(
    r"\b0\s+error(?:\(s\)|s)?\b|\berr\s*=\s*(?:nil|null|<nil>)\b|"
    r'["\'](?:error|err|alert)["\']\s*:\s*(?:null|false|0|""|\'\')',
    re.IGNORECASE,
)

_EXTRACT_PATTERNS = [
    # Severity signals (includes WARNING, EMERG, ALERT, CRITICAL, [5 ERR])
    ("severity", re.compile(
        r"\b(?:ERROR|ERR|WARN(?:ING)?|FATAL|CRIT(?:ICAL)?|EMERG|ALERT)\b",
        re.IGNORECASE,
    )),
    # HTTP 5xx status codes & gateway errors
    ("http_5xx", _HTTP_5XX_QUICK),
    ("gateway_5xx", re.compile(r"\b(?:502 Bad Gateway|503 Service Unavailable|504 Gateway Time-?out)\b", re.IGNORECASE)),
    # Non-zero exit codes & systemd unit failure states
    ("exit_code", re.compile(
        r"exit(?:ed)?\s+(?:with\s+)?code\s+[1-9]|exit\s+status\s+[1-9]|"
        r"status=[1-9]\d*/FAILURE|Failed with result\s+['\"]?(?:exit-code|signal|oom-kill|timeout)['\"]?|"
        r"Start request repeated too quickly",
        re.IGNORECASE,
    )),
    # Stack trace & runtime exception indicators (Python, Node, Go, DB)
    ("stack_trace", re.compile(
        r"at Object\.|at Module\.|Traceback \(most recent|Exception in\s|^\s+at\s|"
        r"\b(?:TypeError|KeyError|ValueError|AttributeError|ImportError|ModuleNotFoundError|"
        r"OperationalError|ReferenceError|SyntaxError|UnhandledPromiseRejection|EADDRINUSE|"
        r"MySQL server has gone away|panic:)\b",
        re.MULTILINE,
    )),
    # OOM signals
    ("oom", _OOM_PATTERN),
    # Kernel/filesystem/DB critical crashes
    ("system_critical", _SYSTEM_CRITICAL_PATTERN),
    # Connection failures
    ("connection", CONNECTION_FAILURE_PATTERN),
    # Resource exhaustion / DB / TLS / Certbot operational failures
    ("ops_failure", re.compile(
        r"Too many open files|Background saving error|MISCONF\s+Redis|"
        r"Some challenges have failed|Failed to renew|DNS problem:\s*NXDOMAIN|"
        r"SSL_do_handshake\(\)\s+failed|cannot load certificate",
        re.IGNORECASE,
    )),
]

# Patterns that indicate critical severity
_CRITICAL_PATTERN = re.compile(
    r"\b(?:FATAL|CRIT(?:ICAL)?|EMERG|ALERT)\b|"
    r"[Oo]ut of [Mm]emory|Killed process|JavaScript heap out of memory|OOM killer|oom-kill|OOMKilled|Cannot allocate memory|"
    r"kernel panic|segfault|Segmentation fault|No space left on device|"
    r"Assertion failure|TRAP:\s*failed Assert|abnormal database system shutdown",
    re.IGNORECASE,
)
_ERROR_PATTERN = re.compile(
    r"\b(?:ERROR|ERR)\b|"
    r"Traceback \(most recent|"
    r"\b(?:TypeError|KeyError|ValueError|AttributeError|ImportError|ModuleNotFoundError|"
    r"OperationalError|ReferenceError|SyntaxError|UnhandledPromiseRejection|EADDRINUSE|"
    r"ECONNREFUSED|502 Bad Gateway|503 Service Unavailable|504 Gateway Time-?out|panic:)\b",
    re.IGNORECASE,
)
_WARN_PATTERN = re.compile(r"\bWARN(?:ING)?\b", re.IGNORECASE)

# Extract non-zero exit code value (PM2, Docker, shell, and systemd status=N/FAILURE; ignores HTTP status=500)
_EXIT_CODE_VALUE = re.compile(
    r"(?:exit(?:ed)?\s+(?:with\s+)?code\s+|exit\s+status\s+)([1-9]\d*)|status=([1-9]\d*)/FAILURE",
    re.IGNORECASE,
)

# Multi-format timestamp extractor for first matched error line:
#   1. ISO / Nginx / standard: 2026-05-28 01:00:00 | 2026/05/28 01:00:00 | 2026-05-28T01:00:00
#   2. Apache / Nginx access:  28/May/2026:01:00:00
#   3. PHP / Roundcube:        21-Sep-2021 06:11:58
#   4. Redis:                  31 Dec 2024 08:43:38
#   5. Syslog / RFC3164:       Dec 10 07:51:12
_TIMESTAMP_PATTERN = re.compile(
    r"(\d{4}[-/]\d{2}[-/]\d{2}[\sT]\d{2}:\d{2}:\d{2}|"
    r"\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}|"
    r"\d{2}-[A-Z][a-z]{2}-\d{4}\s+\d{2}:\d{2}:\d{2}|"
    r"\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}:\d{2}|"
    r"[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

# Default context window: ±5 lines around each matched line
DEFAULT_CONTEXT_WINDOW = 5

# Maximum output lines
MAX_OUTPUT_LINES = 30


def run_sieve(
    raw_content: str,
    filepath: str,
    detected_at: datetime,
    context_window: int = DEFAULT_CONTEXT_WINDOW,
) -> SieveResult:
    """
    Run the two-pass sieve on raw log content.

    Args:
        raw_content: The raw log file content (new lines since last read).
        filepath: Absolute path of the source log file.
        detected_at: UTC datetime of the watchdog fire event (set before calling).
        context_window: Number of lines before/after a match to capture.

    Returns:
        SieveResult with has_signal=True if failure signals detected, False otherwise.
    """
    log_source = Path(filepath).name
    raw_lines = raw_content.splitlines()

    if not raw_lines:
        return SieveResult(
            has_signal=False,
            filtered_lines=[],
            log_source=log_source,
            detected_severity="unknown",
            detected_exit_code=None,
            timestamp_first_error=None,
            detected_at=detected_at,
        )

    # Identify transient systemd helper units (run-u*.service) tied to Logxal wrappers/120 exits
    suppressed_helper_units: set[str] = set()
    for line in raw_lines:
        if "systemd[1]:" in line and _SELF_HELPER_UNIT_TRIGGER_RE.search(line):
            unit_m = _HELPER_UNIT_ID_RE.search(line)
            if unit_m:
                suppressed_helper_units.add(unit_m.group(1))

    # --- Pass 1: Discard noise lines (including multi-line DEBUG and self-platform continuation blocks) ---
    surviving_indices: list[int] = []
    in_debug_block = False
    in_self_platform_block = False
    for i, line in enumerate(raw_lines):
        if _DEBUG_HEADER_PATTERN.search(line) and not _ERROR_OVERRIDE_PATTERN.search(line):
            in_debug_block = True
            in_self_platform_block = False
            continue
        if in_debug_block:
            # Indented or comment continuation lines inside a DEBUG dump (e.g. Certbot nginx.conf)
            if not line.strip() or line[0] in (" ", "\t", "#") or line.startswith("}"):
                continue
            in_debug_block = False

        if in_self_platform_block:
            if not _SYSLOG_RECORD_START_RE.match(line) and _SELF_PLATFORM_CONTINUATION_RE.match(line):
                continue
            in_self_platform_block = False

        if suppressed_helper_units and "systemd[1]:" in line:
            unit_m = _HELPER_UNIT_ID_RE.search(line)
            if unit_m and unit_m.group(1) in suppressed_helper_units:
                continue

        if is_self_platform_noise_line(line):
            in_self_platform_block = True
            continue

        if not _should_discard(line):
            surviving_indices.append(i)

    # --- Pass 2: Extract failure signal lines from survivors ---
    matched_indices: list[int] = []
    detected_severity = "unknown"
    detected_exit_code: Optional[str] = None
    timestamp_first_error: Optional[str] = None
    has_critical = False
    has_error = False
    has_warn = False

    for i in surviving_indices:
        line = raw_lines[i]
        for tag, pattern in _EXTRACT_PATTERNS:
            if pattern.search(line):
                if tag == "severity" and _BENIGN_ERROR_WORD_NOISE_RE.search(line):
                    cleaned_line = _BENIGN_ERROR_WORD_NOISE_RE.sub("", line)
                    if not pattern.search(cleaned_line):
                        continue
                matched_indices.append(i)

                # Severity detection (three-level hierarchy)
                if _CRITICAL_PATTERN.search(line):
                    has_critical = True
                elif _ERROR_PATTERN.search(line):
                    has_error = True
                elif _WARN_PATTERN.search(line):
                    has_warn = True

                # Exit code extraction
                if detected_exit_code is None:
                    ec_match = _EXIT_CODE_VALUE.search(line)
                    if ec_match:
                        detected_exit_code = ec_match.group(1) or ec_match.group(2)

                break  # One match per line is sufficient

    # No signal found — halt
    if not matched_indices:
        return SieveResult(
            has_signal=False,
            filtered_lines=[],
            log_source=log_source,
            detected_severity="unknown",
            detected_exit_code=None,
            timestamp_first_error=None,
            detected_at=detected_at,
        )

    # Determine severity
    if has_critical:
        detected_severity = "critical"
    elif has_error or has_warn:
        detected_severity = "warning"
    else:
        detected_severity = "info"

    # --- Build context windows ---
    # Capture ±context_window lines around matches while intersecting with surviving_indices
    # so Pass-1 discarded noise (access logs, INFO/DEBUG, self-agent lines) is never re-injected.
    surviving_set = set(surviving_indices)
    context_indices: set[int] = set()
    n_lines = len(raw_lines)
    for idx in matched_indices:
        start = max(0, idx - context_window)
        end = min(n_lines - 1, idx + context_window)
        context_indices.update(i for i in range(start, end + 1) if i in surviving_set)

    # Sort and cap at MAX_OUTPUT_LINES (tail-biased so final exception lines in stack traces are preserved)
    sorted_indices = sorted(context_indices)
    if len(sorted_indices) > MAX_OUTPUT_LINES:
        sorted_indices = sorted_indices[-MAX_OUTPUT_LINES:]

    filtered_lines = [raw_lines[i] for i in sorted_indices]

    # Extract timestamp from the first matched error line (best-effort)
    first_match_line = raw_lines[matched_indices[0]]
    ts_match = _TIMESTAMP_PATTERN.search(first_match_line)
    if ts_match:
        timestamp_first_error = ts_match.group(1)

    return SieveResult(
        has_signal=True,
        filtered_lines=filtered_lines,
        log_source=log_source,
        detected_severity=detected_severity,
        detected_exit_code=detected_exit_code,
        timestamp_first_error=timestamp_first_error,
        detected_at=detected_at,
    )
