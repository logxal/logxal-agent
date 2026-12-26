"""
Unit tests for logxal Agent — Log Sieve

Tests the two-pass regex filter logic in collectors/sieve.py.
Run with: python -m pytest tests/test_sieve.py -v
"""

from __future__ import annotations

import sys
import os
from datetime import datetime, timezone

# Ensure the agent directory is in the Python path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from collectors.sieve import run_sieve, SieveResult


def _now():
    return datetime.now(timezone.utc)


class TestSieveInfoOnlyHalt:
    """Test 1: INFO-only lines produce has_signal=False."""

    def test_info_only_lines(self):
        raw = "\n".join([
            "2026-05-28 01:00:00 INFO server started successfully",
            "2026-05-28 01:00:01 INFO listening on port 3000",
            "2026-05-28 01:00:02 INFO connected to database",
            "2026-05-28 01:00:03 DEBUG checking health endpoint",
            "2026-05-28 01:00:04 NOTICE system ready",
        ])
        result = run_sieve(raw, "/var/log/nginx/error.log", _now())
        assert result.has_signal is False
        assert result.filtered_lines == []
        assert result.log_source == "error.log"

    def test_empty_content(self):
        result = run_sieve("", "/var/log/syslog", _now())
        assert result.has_signal is False
        assert result.filtered_lines == []

    def test_whitespace_only(self):
        result = run_sieve("   \n  \n\n  ", "/var/log/syslog", _now())
        assert result.has_signal is False

    def test_http_access_logs_discarded(self):
        raw = "\n".join([
            '10.0.0.1 - - [28/May/2026:01:00:00] "GET /api/health HTTP/1.1" 200 15',
            '10.0.0.1 - - [28/May/2026:01:00:01] "POST /api/data HTTP/1.1" 200 340',
            '10.0.0.1 - - [28/May/2026:01:00:02] "GET /static/main.js HTTP/1.1" 304 0',
        ])
        result = run_sieve(raw, "/var/log/nginx/access.log", _now())
        assert result.has_signal is False

    def test_self_agent_syslog_lines_discarded(self):
        """Agent's own disconnect/retry logs in syslog must not cause self-incident loops."""
        raw = "\n".join([
            'Dec 13 23:06:14 host logxal-agent[41505]: {"error": "[Errno 111] Connect call failed", "event": "agent_ws_disconnected", "logger": "utils.ws_client", "level": "warning"}',
            'Dec 13 23:06:14 host python[41505]: {"error": "[Errno 111] Connect call failed (\'192.168.252.1\', 8000)", "fallback_poll_interval": 30, "reconnect_in_seconds": 60.8, "event": "agent_ws_disconnected", "logger": "utils.ws_client", "level": "warning", "timestamp": "2026-12-13T18:06:14.010320Z"}',
            'Dec 13 23:06:31 host python[41505]: {"reason": "connection_refused", "event": "heartbeat_failed", "logger": "reporters.heartbeat", "level": "warning", "timestamp": "2026-12-13T18:06:31.893825Z"}',
        ])
        result = run_sieve(raw, "/var/log/syslog", _now())
        assert result.has_signal is False
        assert result.filtered_lines == []


class TestSieveErrorDetection:
    """Test 2: ERROR lines produce has_signal=True with correct context."""

    def test_connection_refused(self):
        raw = "2026/05/28 01:00:00 [error] 1234#0: *5678 connect() failed (111: Connection refused) while connecting to upstream"
        result = run_sieve(raw, "/var/log/nginx/error.log", _now())
        assert result.has_signal is True
        assert result.log_source == "error.log"
        assert len(result.filtered_lines) >= 1
        assert "Connection refused" in result.filtered_lines[0]

    def test_oom_detection(self):
        raw = "May 28 01:00:00 server kernel: Out of memory: Killed process 1234 (node)"
        result = run_sieve(raw, "/var/log/syslog", _now())
        assert result.has_signal is True
        assert result.detected_severity == "critical"
        assert result.log_source == "syslog"

    def test_fatal_severity(self):
        raw = "2026-05-28 01:00:00 FATAL database connection pool exhausted"
        result = run_sieve(raw, "/var/log/app.log", _now())
        assert result.has_signal is True
        assert result.detected_severity == "critical"

    def test_exit_code_extraction(self):
        raw = "PM2 | App [my-app:0] exited with code 1 via signal SIGTERM"
        result = run_sieve(raw, "/home/user/.pm2/logs/app.log", _now())
        assert result.has_signal is True
        assert result.detected_exit_code == "1"
        assert result.log_source == "app.log"

    def test_stack_trace(self):
        raw = "\n".join([
            "Traceback (most recent call last):",
            '  File "/app/server.py", line 42, in handler',
            "    raise ValueError('invalid input')",
            "ValueError: invalid input",
        ])
        result = run_sieve(raw, "/var/log/gunicorn/error.log", _now())
        assert result.has_signal is True
        assert result.log_source == "error.log"

    def test_http_5xx(self):
        raw = '10.0.0.1 - - [28/May/2026] "GET /api/data HTTP/1.1" 502 150'
        result = run_sieve(raw, "/var/log/nginx/error.log", _now())
        assert result.has_signal is True

    def test_detected_at_set(self):
        now = _now()
        raw = "ERROR something broke"
        result = run_sieve(raw, "/var/log/app.log", now)
        assert result.detected_at == now


class TestSieveContextWindow:
    """Test 3: Context window captures surviving lines and never re-injects Pass-1 noise."""

    def test_context_window_bounded(self):
        """Pass-1 discarded INFO/access lines inside ±5 window are excluded; surviving lines kept."""
        lines = [
            "2026-05-28 01:00:00 INFO starting server",
            '10.0.0.1 - - [28/May/2026:01:00:01] "GET /health HTTP/1.1" 200 15',
            "context before stack frame",
            "2026-05-28 01:00:03 ERROR upstream connect() failed (111: Connection refused)",
            "context after stack frame",
            "2026-05-28 01:00:05 INFO retry successful",
            "2026-05-28 01:00:06 INFO server ready",
        ]
        raw = "\n".join(lines)
        result = run_sieve(raw, "/var/log/nginx/error.log", _now())
        assert result.has_signal is True
        assert result.filtered_lines == [
            "context before stack frame",
            "2026-05-28 01:00:03 ERROR upstream connect() failed (111: Connection refused)",
            "context after stack frame",
        ]

    def test_context_window_multiple_errors(self):
        """Multiple errors with overlapping windows deduplicate surviving context lines."""
        lines = []
        for i in range(20):
            if i in (5, 15):
                lines.append(f"2026-05-28 01:00:{i:02d} ERROR something broke at line {i}")
            else:
                lines.append(f"context frame {i}")
        raw = "\n".join(lines)
        result = run_sieve(raw, "/var/log/app.log", _now())
        assert result.has_signal is True
        assert len(result.filtered_lines) == 20

    def test_cap_at_30_lines(self):
        """Output is capped at 30 lines max."""
        lines = []
        for i in range(50):
            if i % 5 == 0:
                lines.append(f"ERROR failure at point {i}")
            else:
                lines.append(f"some log line {i}")
        raw = "\n".join(lines)
        result = run_sieve(raw, "/var/log/app.log", _now())
        assert result.has_signal is True
        assert len(result.filtered_lines) <= 30

    def test_log_source_from_filename(self):
        """log_source is derived from the filename, not the full path."""
        cases = [
            ("/var/log/nginx/error.log", "error.log"),
            ("/home/user/.pm2/logs/app-out.log", "app-out.log"),
            ("/var/log/gunicorn/access.log", "access.log"),
            ("/var/log/syslog", "syslog"),
        ]
        for filepath, expected_source in cases:
            result = run_sieve("ERROR test", filepath, _now())
            assert result.log_source == expected_source, f"Expected {expected_source}, got {result.log_source}"


class TestSelfPlatformAndSshdNoiseSuppression:
    """Self-hosted Logxal control-plane telemetry and benign sshd preauth drops are filtered."""

    def test_control_plane_non_fatal_telemetry_discarded_but_real_crashes_kept(self):
        noise_lines = "\n".join([
            '2026-12-22T15:00:00Z host logxal-celery-long[101]: {"event": "incident_create_dedup_race", "logger": "services.incident", "level": "warning"}',
            '2026-12-22T17:06:05+01:00 host logxal-backend[4076972]: 2026-12-22 17:06:05 [warning  ] incident_create_dedup_race     dedup_key=docker_daemon_unavailable:docker',
            'Traceback (most recent call last):',
            '  File "/opt/logxal/logxal-backend/app/services/incident_service.py", line 225, in create_incident',
            'DETAIL:  Key (server_id, dedup_key)=(abc, nginx_bad_config:nginx) already exists.',
            '2026-12-22T15:00:01Z host logxal-backend[102]: {"event": "agent_security_coverage_degraded", "logger": "routers.agent", "level": "warning"}',
            '2026-12-22T09:26:49+01:00 host logxal-backend[1042808]: 2026-12-22 09:26:49 [info     ] incident_created               incident_id=5493c7e6 server=log severity=critical type=security_web_attack',
            '2026-12-22T15:00:02Z host logxal-celery-long[101]: 2026-12-22 15:00:02 [error    ] llm_call_failed provider=openrouter status=404',
            '2026-12-22T15:00:03Z host logxal-celery-long[101]: 2026-12-22 15:00:03 [warning  ] openrouter_http_error          status_code=404 model=google/gemini-2.5-flash',
            '2026-12-22T17:22:34.477678+01:00 host systemd[1]: run-u168114.service: Main process exited, code=exited, status=120/n/a',
            "2026-12-22T17:22:34.478283+01:00 host systemd[1]: run-u168114.service: Failed with result 'exit-code'.",
            '2026-12-22T17:22:34.478678+01:00 host systemd[1]: Failed to start run-u168114.service - /bin/bash /opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh status.',
        ])
        res_noise = run_sieve(noise_lines, "/var/log/syslog", _now())
        assert res_noise.has_signal is False
        assert res_noise.filtered_lines == []

        real_crash = "\n".join([
            '2026-12-22T15:05:00Z host logxal-backend[102]: CRITICAL database engine connection pool exhausted',
            '2026-12-22T15:05:01Z host systemd[1]: logxal-backend.service: Main process exited, code=exited, status=1/FAILURE',
            "2026-12-22T15:05:02Z host systemd[1]: run-u999999.service: Failed with result 'exit-code'.",
        ])
        res_crash = run_sieve(real_crash, "/var/log/syslog", _now())
        assert res_crash.has_signal is True
        assert res_crash.detected_severity == "critical"

    def test_untrusted_app_logs_cannot_spoof_self_platform_suppression(self):
        spoofed = '2026-12-22T16:00:00Z host nginx[900]: [error] "event": "llm_call_failed" connect() failed (111: Connection refused) uq_incidents_server_dedup_open'
        res = run_sieve(spoofed, "/var/log/nginx/error.log", _now())
        assert res.has_signal is True

    def test_routine_sshd_preauth_drops_discarded_but_real_sshd_errors_kept(self):
        noise = "\n".join([
            "2026-12-22T14:51:04Z host sshd[1811314]: error: kex_exchange_identification: read: Connection reset by peer",
            "2026-12-22T14:51:05Z host sshd[1811315]: error: send_error: write: Connection reset by peer",
            "2026-12-22T14:51:06Z host sshd[1811316]: Connection reset by 127.0.0.1 port 43756",
            "2026-12-22T14:51:07Z host sshd[1811317]: Connection reset by 127.0.0.1 port 44120 [preauth]",
        ])
        res_noise = run_sieve(noise, "/var/log/auth.log", _now())
        assert res_noise.has_signal is False

        real_err = "2026-12-22T14:52:00Z host sshd[991]: fatal: Cannot bind any address."
        res_err = run_sieve(real_err, "/var/log/auth.log", _now())
        assert res_err.has_signal is True
        assert res_err.detected_severity == "critical"


if __name__ == "__main__":
    import pytest
    pytest.main([__file__, "-v"])
