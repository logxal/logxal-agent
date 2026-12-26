"""
logxal Agent — 3-Class Business-Critical & Runtime Failure Classifier (v3)

Detects application & integration failures without vendor-prefix regex lists using
a pure-Python Drain log-template miner (`utils/drain_miner.py`), traffic-independent
3-class thresholds, cooldown bypass on severity escalation, and OS emergency bypass.

Classes:
- Class A (`class_a_structural`): deterministic fatal config/auth/schema errors -> critical @ >= 1
- Class B (`class_b_core_transient`): core payment/email runtime errors -> hold #1, warning @ >= 2/30m, critical @ >= 5/15m
- Class C (`class_c_runtime_5xx`): generic HTTP 5xx/unhandled exceptions -> hold #1, low-traffic counts or >= 2%/10% rate
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from typing import Any, Optional

from collectors.sieve import _INTERACTIVE_PSQL_NOISE_RE
from utils.drain_miner import DrainTemplateMiner

MAX_SLIDING_WINDOW_SECONDS = 1800.0
POST_EMIT_COOLDOWN_SECONDS = 300.0
MAX_TRACKED_KEYS = 256

CLASS_B_WARN_THRESHOLD = 2
CLASS_B_WARN_WINDOW = 1800.0
CLASS_B_CRIT_THRESHOLD = 5
CLASS_B_CRIT_WINDOW = 900.0

CLASS_C_LOW_TRAFFIC_MIN_REQS = 20
CLASS_C_WARN_THRESHOLD = 3
CLASS_C_WARN_WINDOW = 1800.0
CLASS_C_POST_RESTART_WARN_THRESHOLD = 2
CLASS_C_POST_RESTART_WARN_WINDOW = 900.0
CLASS_C_CRIT_THRESHOLD = 10
CLASS_C_CRIT_WINDOW = 600.0

CLASS_C_HIGH_TRAFFIC_WINDOW = 300.0
CLASS_C_HIGH_TRAFFIC_WARN_RATE = 2.0
CLASS_C_HIGH_TRAFFIC_WARN_HITS = 3
CLASS_C_HIGH_TRAFFIC_CRIT_RATE = 10.0
CLASS_C_HIGH_TRAFFIC_CRIT_HITS = 5

# OS emergencies must NEVER be held behind app_impact blip holding
_OS_EMERGENCY_RE = re.compile(
    r"(?:\bOut of memory\b|\bOOMKilled\b|\bKilled process\b|\bsegfault\b|"
    r"\bkernel panic\b|\bNo space left on device\b|\bdisk full\b|\bFATAL\b)",
    re.IGNORECASE,
)

# Exclude inbound client 401/403 HTTP access/route logs BEFORE provider matching
_INBOUND_HTTP_CLIENT_AUTH_RE = re.compile(
    r'(?:"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/[^"]*\s+HTTP/[^"]*"\s+40[13]\b|'
    r'\b(?:GET|POST|PUT|PATCH|DELETE)\s+/\S*(?:\s+[^\n]{0,120})?(?:\bstatus[=:]\s*40[13]\b|"status":\s*40[13]\b|\s40[13]\b))',
    re.IGNORECASE,
)

_PAYMENT_PROVIDER_CTX_RE = re.compile(
    r"\b(?:paddle_(?:checkout|webhook|portal|refund)_failed|payment_provider|payment_gateway|checkout_api|"
    r"Paddle|Stripe|PayPal|Braintree|Lemon\s?Squeezy|Polar|Razorpay|Safepay|PayFast|Adyen|Square|Mollie|"
    r"StripeAuthenticationError|PaddleError|SignatureVerificationError)\b",
    re.IGNORECASE,
)
_PAYMENT_FATAL_MARKER_RE = re.compile(
    r"(?:authentication_malformed|invalid_api_key|expired\s+api\s+key|StripeAuthenticationError|PaddleError|SignatureVerificationError|"
    r"webhook\s+signature.*(?:invalid|failed|mismatch)|\"status\":\s*40[13]\b|\bstatus[=:]\s*40[13]\b)",
    re.IGNORECASE,
)
_PAYMENT_FATAL_RE = re.compile(
    r"\b(?:StripeAuthenticationError|PaddleError|SignatureVerificationError|invalid_api_key|authentication_malformed)\b",
    re.IGNORECASE,
)
_PAYMENT_TRANSIENT_RE = re.compile(
    r"(?:(?:paddle|stripe|paypal|razorpay|safepay|payfast|checkout|payment)[_ ]?(?:checkout|webhook|portal|refund|session|charge|gateway)?[_ ]?(?:failed|error|timeout|\b5\d{2}\b)|"
    r"stripe\.(?:error|api_requestor)|checkout[_ ]session.*(?:failed|error|5\d{2}|timeout)|"
    r"payment[_ ]webhook.*(?:failed|error|5\d{2}|timeout))",
    re.IGNORECASE,
)

_EMAIL_FATAL_RE = re.compile(
    r"(?:SMTPAuthenticationError|\b535\b.*(?:authentication|auth)|relay access denied|"
    r"\b(?:Resend|Postmark|SendGrid|Mailgun|Amazon\s+SES|SES|Brevo|SparkPost|Mailjet|Mailtrap|smtp|mailer|mail_provider)\b"
    r"[^\n]{0,120}(?:401|403|invalid[_ ]api[_ ]key|unauthorized|forbidden|authentication\s+failed))",
    re.IGNORECASE,
)
_EMAIL_TRANSIENT_RE = re.compile(
    r"(?:(?:smtplib|smtp|mailer|mail_sender|send_email|email_delivery)\b.*(?:error|failed|exception|refused|timeout|\b5\d{2}\b))",
    re.IGNORECASE,
)

_AUTH_IDENTITY_FATAL_RE = re.compile(
    r"(?:jwks\s+(?:fetch|refresh|key)\s+failed|oidc\s+discovery\s+failed|"
    r"token\s+signing\s+key\s+(?:missing|invalid)|"
    r"saml\s+certificate.*(?:expired|invalid|mismatch)|"
    r"oauth\s+client\s+(?:secret|credentials).*(?:invalid|mismatch|unauthorized))",
    re.IGNORECASE,
)

_DB_SCHEMA_FATAL_RE = re.compile(
    r"(?:(?:psycopg|asyncpg|sqlalchemy|prisma|alembic|django\.db|typeorm|sequelize|mysql|postgres(?:ql)?|ERROR:)"
    r".*(?:UndefinedColumn|UndefinedTable|column\s+[\w.\"]+\s+does not exist|"
    r"relation\s+[\w.\"]+\s+does not exist|too many connections|remaining connection slots are reserved))",
    re.IGNORECASE,
)

_HTTP_5XX_SERVER_RE = re.compile(
    r"(?:(?:uvicorn|gunicorn|fastapi|django|express|next|rails|laravel)[^\n]{0,180}\b50[0234]\b|"
    r"\b50[0234]\b[^\n]{0,180}(?:uvicorn|gunicorn|fastapi|django|express|next|rails|laravel))",
    re.IGNORECASE,
)

_RUNTIME_EXCEPTION_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|\bUnhandled\b.*\bException\b)",
    re.IGNORECASE,
)

_API_5XX_RUNTIME_RE = re.compile(
    r"(?:Traceback \(most recent call last\):|\bUnhandled\b.*\bException\b|"
    r"(?:uvicorn|gunicorn|fastapi|django|express|next|rails|laravel)[^\n]{0,180}\b50[0234]\b|"
    r"\b50[0234]\b[^\n]{0,180}(?:uvicorn|gunicorn|fastapi|django|express|next|rails|laravel))",
    re.IGNORECASE,
)

_DEFAULT_DRAIN_MINER = DrainTemplateMiner()


def reset_default_drain_miner() -> None:
    """Reset module-level Drain miner state (used by unit tests)."""
    global _DEFAULT_DRAIN_MINER
    _DEFAULT_DRAIN_MINER = DrainTemplateMiner()


@dataclass(frozen=True)
class AppImpactMatch:
    category: str               # payment_billing | email_delivery | auth_identity | database_migration | api_5xx_spike
    failure_class: str          # class_a_structural | class_b_core_transient | class_c_runtime_5xx
    trigger_reason: str         # fatal_config | pattern_threshold_met | rate_threshold_met | escalated_to_critical
    count_in_window: int
    window_seconds: int
    severity: str               # warning | critical
    signature: str
    template: str
    is_new_template: bool
    headline: str
    error_rate_pct: Optional[float] = None
    hold_isolated_blip: bool = False


_HEADLINES: dict[str, str] = {
    "payment_billing": "Business-critical payment/checkout failure",
    "email_delivery": "Business-critical email/SMTP delivery failure",
    "auth_identity": "Business-critical identity/OAuth configuration failure",
    "database_migration": "Business-critical database schema or connection pool failure",
    "api_5xx_spike": "Repeated backend unhandled exception / 5xx pattern",
}


def _match_line(line: str) -> Optional[tuple[str, str]]:
    """Return `(category, failure_class)` for a line, or None."""
    if not line or not line.strip():
        return None
    if _INTERACTIVE_PSQL_NOISE_RE.search(line):
        return None
    if _INBOUND_HTTP_CLIENT_AUTH_RE.search(line) and not _PAYMENT_FATAL_RE.search(line):
        return None
    if _PAYMENT_FATAL_RE.search(line) or (
        _PAYMENT_PROVIDER_CTX_RE.search(line) and _PAYMENT_FATAL_MARKER_RE.search(line)
    ):
        return ("payment_billing", "class_a_structural")
    if _EMAIL_FATAL_RE.search(line):
        return ("email_delivery", "class_a_structural")
    if _AUTH_IDENTITY_FATAL_RE.search(line):
        return ("auth_identity", "class_a_structural")
    if _DB_SCHEMA_FATAL_RE.search(line):
        return ("database_migration", "class_a_structural")

    if _PAYMENT_TRANSIENT_RE.search(line):
        return ("payment_billing", "class_b_core_transient")
    if _EMAIL_TRANSIENT_RE.search(line):
        return ("email_delivery", "class_b_core_transient")
    if _API_5XX_RUNTIME_RE.search(line):
        return ("api_5xx_spike", "class_c_runtime_5xx")
    return None


def _count_within(dq: deque[float], now_ts: float, window_seconds: float) -> int:
    cutoff = now_ts - window_seconds
    cnt = 0
    for ts in reversed(dq):
        if ts < cutoff:
            break
        cnt += 1
    return cnt


def evaluate_app_impact(
    filtered_lines: list[str],
    source_file: str,
    *,
    now_ts: float,
    pattern_windows: dict[str, deque[float]],
    escalate_cooldowns: dict[str, Any],
    drain_miner: Optional[DrainTemplateMiner] = None,
    http_traffic_stats: Optional[dict[str, Any]] = None,
    post_restart_active: bool = False,
) -> tuple[Optional[AppImpactMatch], bool]:
    """
    Evaluate filtered failure lines against the v3 3-class traffic-independent taxonomy.

    Must run BEFORE `logs.py` template/burst cooldowns so pattern counts accumulate
    accurately across quiet and noisy files alike.
    """
    if not filtered_lines:
        return None, False

    has_os_emergency = any(_OS_EMERGENCY_RE.search(ln or "") for ln in filtered_lines)

    best: Optional[tuple[str, str, str]] = None
    priority = {
        "payment_billing": 5,
        "database_migration": 4,
        "email_delivery": 3,
        "auth_identity": 2,
        "api_5xx_spike": 1,
    }
    best_rank = -1
    for line in filtered_lines:
        matched = _match_line(line)
        if not matched:
            continue
        cat, fclass = matched
        rank = priority.get(cat, 0) + (10 if fclass == "class_a_structural" else 0)
        if rank > best_rank:
            best_rank = rank
            best = (cat, fclass, line)

    if best is None:
        return None, False

    cat, fclass, sample_line = best
    if has_os_emergency and fclass != "class_a_structural":
        # Never swallow or delay OOM / kernel panic / disk-full / FATAL emergencies
        return None, False

    # AGT-H4: Do not collapse every Python exception into `"Traceback (most recent call last):"`;
    # pick the actual exception summary line at the tail of the traceback for Drain clustering.
    cluster_sample_line = sample_line
    if "Traceback (most recent call last):" in sample_line:
        for cand_ln in reversed(filtered_lines):
            stripped_cand = (cand_ln or "").strip()
            if (
                stripped_cand
                and not stripped_cand.startswith(("File \"", "Traceback (most recent call last):"))
                and not (cand_ln or "").startswith((" ", "\t"))
            ):
                cluster_sample_line = stripped_cand
                break

    miner = drain_miner or _DEFAULT_DRAIN_MINER
    ns = f"{cat}:{source_file}"
    drain_res = miner.add_log_message(cluster_sample_line, namespace=ns)
    template = drain_res.template or cluster_sample_line.strip()[:140]
    is_new_template = bool(drain_res.is_new_template)
    # Key sliding window & cooldown by immutable Drain cluster_id so wildcards learned
    # on hit #2 never split hit #1 and hit #2 into separate keys.
    cluster_token = f"c{drain_res.cluster_id}" if drain_res.cluster_id > 0 else template[:140]
    sig_key = f"{cat}:{source_file}:{cluster_token}"

    dq = pattern_windows.setdefault(sig_key, deque())
    max_cutoff = now_ts - MAX_SLIDING_WINDOW_SECONDS
    while dq and dq[0] < max_cutoff:
        dq.popleft()
    dq.append(now_ts)

    if len(pattern_windows) > MAX_TRACKED_KEYS:
        for k in [
            k for k, vals in pattern_windows.items() if not vals or vals[-1] < max_cutoff
        ]:
            del pattern_windows[k]
        if len(pattern_windows) > MAX_TRACKED_KEYS:
            oldest_keys = sorted(pattern_windows.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
            for k, _ in oldest_keys[: len(pattern_windows) - MAX_TRACKED_KEYS]:
                del pattern_windows[k]

    emit_severity: Optional[str] = None
    trigger_reason: Optional[str] = None
    count_in_window = 0
    used_window = 0
    error_rate_pct: Optional[float] = None

    if fclass == "class_a_structural":
        emit_severity = "critical"
        trigger_reason = "fatal_config"
        count_in_window = _count_within(dq, now_ts, CLASS_B_CRIT_WINDOW)
        used_window = int(CLASS_B_CRIT_WINDOW)
    elif fclass == "class_b_core_transient":
        cnt_15m = _count_within(dq, now_ts, CLASS_B_CRIT_WINDOW)
        cnt_30m = _count_within(dq, now_ts, CLASS_B_WARN_WINDOW)
        if cnt_15m >= CLASS_B_CRIT_THRESHOLD:
            emit_severity = "critical"
            trigger_reason = "pattern_threshold_met"
            count_in_window = cnt_15m
            used_window = int(CLASS_B_CRIT_WINDOW)
        elif cnt_30m >= CLASS_B_WARN_THRESHOLD:
            emit_severity = "warning"
            trigger_reason = "pattern_threshold_met"
            count_in_window = cnt_30m
            used_window = int(CLASS_B_WARN_WINDOW)
    else:
        # Class C: generic HTTP 5xx / unhandled runtime exception.
        # Only gate on global HTTP 5xx error rate for actual HTTP 5xx lines so background
        # worker / cron / Celery Python tracebacks are never silenced by healthy web traffic.
        is_http_5xx = bool(_HTTP_5XX_SERVER_RE.search(sample_line))
        stats_ok = (
            is_http_5xx
            and isinstance(http_traffic_stats, dict)
            and bool(http_traffic_stats.get("available"))
            and int(http_traffic_stats.get("total_requests") or 0) >= CLASS_C_LOW_TRAFFIC_MIN_REQS
        )
        if stats_ok and isinstance(http_traffic_stats, dict):
            rate = float(http_traffic_stats.get("error_rate_pct") or 0.0)
            cnt_5m = _count_within(dq, now_ts, CLASS_C_HIGH_TRAFFIC_WINDOW)
            stats_5xx = max(cnt_5m, int(http_traffic_stats.get("status_5xx") or 0))
            if rate >= CLASS_C_HIGH_TRAFFIC_CRIT_RATE and stats_5xx >= CLASS_C_HIGH_TRAFFIC_CRIT_HITS:
                emit_severity = "critical"
                trigger_reason = "rate_threshold_met"
                count_in_window = cnt_5m
                used_window = int(CLASS_C_HIGH_TRAFFIC_WINDOW)
                error_rate_pct = round(rate, 2)
            elif rate >= CLASS_C_HIGH_TRAFFIC_WARN_RATE and stats_5xx >= CLASS_C_HIGH_TRAFFIC_WARN_HITS:
                emit_severity = "warning"
                trigger_reason = "rate_threshold_met"
                count_in_window = cnt_5m
                used_window = int(CLASS_C_HIGH_TRAFFIC_WINDOW)
                error_rate_pct = round(rate, 2)
        else:
            cnt_10m = _count_within(dq, now_ts, CLASS_C_CRIT_WINDOW)
            warn_thresh = (
                CLASS_C_POST_RESTART_WARN_THRESHOLD
                if post_restart_active
                else CLASS_C_WARN_THRESHOLD
            )
            warn_win = (
                CLASS_C_POST_RESTART_WARN_WINDOW
                if post_restart_active
                else CLASS_C_WARN_WINDOW
            )
            cnt_warn = _count_within(dq, now_ts, warn_win)
            if cnt_10m >= CLASS_C_CRIT_THRESHOLD:
                emit_severity = "critical"
                trigger_reason = "pattern_threshold_met"
                count_in_window = cnt_10m
                used_window = int(CLASS_C_CRIT_WINDOW)
            elif cnt_warn >= warn_thresh:
                emit_severity = "warning"
                trigger_reason = "pattern_threshold_met"
                count_in_window = cnt_warn
                used_window = int(warn_win)

    if emit_severity is None or trigger_reason is None:
        # Hold isolated blip #1/#2 for Class B & Class C so single blips never leak into log_error
        return (None, False) if has_os_emergency else (None, True)

    prev_entry = escalate_cooldowns.get(sig_key)
    prev_ts: Optional[float] = None
    prev_sev: Optional[str] = None
    if isinstance(prev_entry, tuple) and len(prev_entry) == 2:
        prev_ts, prev_sev = float(prev_entry[0]), str(prev_entry[1])
    elif isinstance(prev_entry, (int, float)):
        prev_ts, prev_sev = float(prev_entry), "critical"

    escalated_bypass = emit_severity == "critical" and prev_sev == "warning"
    if (
        prev_ts is not None
        and (now_ts - prev_ts) < POST_EMIT_COOLDOWN_SECONDS
        and not escalated_bypass
    ):
        return (None, False) if has_os_emergency else (None, True)

    if escalated_bypass:
        trigger_reason = "escalated_to_critical"

    escalate_cooldowns[sig_key] = (now_ts, emit_severity)
    if len(escalate_cooldowns) > MAX_TRACKED_KEYS:
        for k in [
            k
            for k, val in escalate_cooldowns.items()
            if (now_ts - (float(val[0]) if isinstance(val, tuple) else float(val))) >= POST_EMIT_COOLDOWN_SECONDS
        ]:
            del escalate_cooldowns[k]
        if len(escalate_cooldowns) > MAX_TRACKED_KEYS:
            by_age = sorted(
                escalate_cooldowns.items(),
                key=lambda item: float(item[1][0]) if isinstance(item[1], tuple) else float(item[1]),
            )
            for k, _ in by_age[: len(escalate_cooldowns) - MAX_TRACKED_KEYS]:
                del escalate_cooldowns[k]

    return (
        AppImpactMatch(
            category=cat,
            failure_class=fclass,
            trigger_reason=trigger_reason,
            count_in_window=count_in_window,
            window_seconds=used_window,
            severity=emit_severity,
            signature=sig_key,
            template=template[:220],
            is_new_template=is_new_template,
            headline=_HEADLINES.get(cat, "Business-critical application failure"),
            error_rate_pct=error_rate_pct,
            hold_isolated_blip=False,
        ),
        False,
    )
