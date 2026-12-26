"""
Logxal Agent — Unified Output & Log Secret Redactor

Mirrors backend `SecretRedactor._STATIC_PATTERNS` so sensitive values are scrubbed
on-host BEFORE telemetry, logs, or command stdout/stderr ever leave the VPS.
Uses stdlib `re` only to respect the agent's <35 MB RSS footprint.
"""

from __future__ import annotations

import re

REDACTED_MARKER = "***REDACTED***"

_ANSI_CONTROL_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")

# Fast-path guarded patterns: (optional_substring_hint, compiled_regex, replacement)
# Substring hints avoid running expensive regexes on lines that cannot possibly match.
_STATIC_SECRET_PATTERNS: tuple[tuple[str | None, re.Pattern[str], str], ...] = (
    # Connection URIs with credentials: scheme://user:pass@host/path
    (
        "://",
        re.compile(
            r"(?i)\b(postgres(?:ql)?|mysql(?:i)?|mongodb(?:\+srv)?|redis(?:s)?|amqp(?:s)?|kafka|bolt|ws|wss)://([^\s:@\"'<>/]+):[^\s:@\"'<>/]+@([^\s\"'>]+)"
        ),
        r"\g<1>://\g<2>:***REDACTED***@\g<3>",
    ),
    # Password-only URI (e.g. redis://:password@host)
    (
        "://:",
        re.compile(
            r"(?i)\b(redis(?:s)?|amqp(?:s)?|mongodb(?:\+srv)?)://:[^\s:@\"'<>/]+@([^\s\"'>]+)"
        ),
        r"\g<1>://:***REDACTED***@\g<2>",
    ),
    # HTTPS basic auth userinfo (disallow '/' in userinfo so URL paths containing emails are preserved)
    (
        "://",
        re.compile(r"(?i)\b(https?)://[^\s:@\"'<>/]+:[^\s:@\"'<>/]+@([^\s\"'<>]+)"),
        r"\g<1>://***REDACTED***@\g<2>",
    ),
    # cPanel session tokens in URL paths (e.g. /cpsess6320106408/...)
    (
        "cpsess",
        re.compile(r"(?i)(/cpsess)\d{6,}(/)"),
        r"\g<1>***REDACTED***\g<2>",
    ),
    # Sensitive query-string parameters (strict '=' without skipping whitespace so empty '?token= HTTP/2' is safe)
    (
        "=",
        re.compile(
            r"(?i)([?&](?:_?token|access_token|refresh_token|api[_-]?key|apikey|key|secret|password|passwd|pwd|auth|session_id|sess_id|phpsessid)=)([^&\s\"'<>)\]]+)"
        ),
        r"\g<1>***REDACTED***",
    ),
    # Cookie / Set-Cookie & custom auth headers
    (
        ":",
        re.compile(
            r"(?i)\b((?:Set-)?Cookie|X-Api-Key|X-Auth-Token|X-Logxal-Auth|X-Admin-Stepup-Token)(\s*:\s*)([^\r\n;\"']+)"
        ),
        r"\g<1>\g<2>***REDACTED***",
    ),
    # Key-value secret assignments
    # - Uses horizontal whitespace [ \t]* (never crosses newlines or eats empty '?token= HTTP/2"')
    # - Preserves closing parens/brackets and MySQL/MariaDB boolean literals like '(using password: YES/NO)'
    (
        None,
        re.compile(
            r"""(?i)(['"]?(?:api[_-]?key|apikey|secret|private[_-]?key|client[_-]?secret|aws[_-]?secret|access[_-]?key|token|password|passwd|pwd|jwt|auth[_-]?token|cookie[_-]?secret|encryption[_-]?key|db_uri|database_url|credential)['"]?[ \t]*[:=][ \t]*['"]?)(?!(?:YES|NO|true|false|null|none)\b)(?!HTTP/)([^'"\s,;&|>)\]]+)(['"]?)"""
        ),
        r"\g<1>***REDACTED***\g<3>",
    ),
    # Private key blocks (multiline PEM; uses [\s\S]+? to avoid alternation backtracking/ReDoS)
    (
        "PRIVATE KEY-----",
        re.compile(
            r"(?i)-----BEGIN (?:RSA |EC |DSA |PGP |OPENSSH |)PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |PGP |OPENSSH |)PRIVATE KEY-----"
        ),
        "***REDACTED_PRIVATE_KEY***",
    ),
    # Authorization headers
    (
        "Authorization",
        re.compile(
            r"(?i)\b(Authorization[ \t]*[:=][ \t]*(?:Bearer|Basic|Token)[ \t]+)([A-Za-z0-9._~+/=-]{12,})"
        ),
        r"\g<1>***REDACTED***",
    ),
    # Standalone Bearer token
    (
        "Bearer",
        re.compile(r"(?i)\b(Bearer[ \t]+)([A-Za-z0-9._~+/=-]{16,})\b"),
        r"\g<1>***REDACTED***",
    ),
    # AWS access keys
    (
        "AKIA",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "***REDACTED_AWS_KEY***",
    ),
    # Cloud & vendor tokens (Google/Gemini, GitHub, Stripe, OpenRouter, OpenAI, Anthropic, GitLab, HuggingFace, Slack)
    (
        None,
        re.compile(
            r"\b(?:AIza[0-9A-Za-z\-_]{35}|gh[opsur]_[A-Za-z0-9_\-]{20,}|github_pat_[A-Za-z0-9_\-]{40,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9+/=]{16,}|sk-or-v1-[A-Za-z0-9_\-]{20,}|sk-proj-[A-Za-z0-9_\-]{20,}|sk-ant-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{24,}|glpat-[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{20,}|xox[baprs]-[0-9a-zA-Z-]{10,})\b"
        ),
        "***REDACTED_API_KEY***",
    ),
    # Standalone JWTs
    (
        "eyJ",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
        REDACTED_MARKER,
    ),
)


def scrub_secrets(text: str, *, strip_ansi: bool = True) -> str:
    """Scrub secrets, credentials, PEM keys, DB URIs, and ANSI control chars from text."""
    if not text:
        return text
    cleaned = _ANSI_CONTROL_RE.sub("", text) if strip_ansi else text
    lower_cache: str | None = None
    for hint, pattern, repl in _STATIC_SECRET_PATTERNS:
        if hint is not None:
            if hint in ("AKIA", "eyJ", "://", "://:", ":"):
                if hint not in cleaned:
                    continue
            else:
                if lower_cache is None:
                    lower_cache = cleaned.lower()
                if hint.lower() not in lower_cache:
                    continue
        new_cleaned = pattern.sub(repl, cleaned)
        if new_cleaned is not cleaned:
            cleaned = new_cleaned
            lower_cache = None
    return cleaned
