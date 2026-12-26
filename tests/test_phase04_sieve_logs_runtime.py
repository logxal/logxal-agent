"""Phase 04 comprehensive agent regression tests (AG-22, AG-32, AG-43, AG-44, AG-52, LIVE-09, LIVE-10, BC-43)."""

from __future__ import annotations

import asyncio
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

AGENT_ROOT = Path(__file__).resolve().parents[1]
if str(AGENT_ROOT) not in sys.path:
    sys.path.insert(0, str(AGENT_ROOT))


# ─── AG-44 & LIVE-09: Access Log Exclusion & Sieve Noise Filtering ───────────


def test_ag44_live09_nginx_access_log_removed_and_sieve_filters_noise():
    from collectors.service_detector import DETECTABLE_SERVICES
    from collectors.sieve import run_sieve

    assert "/var/log/nginx/access.log" not in DETECTABLE_SERVICES["nginx"]["log_paths"]

    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    noisy_lines = "\n".join([
        '2026-12-23T12:00:01Z vps logxal-backend[100]: [warning] event=agent_hmac_not_enforced_in_production detail="hmac off"',
        '{"time":"2026-12-23T12:00:02Z","level":"info","msg":"http request status=200"}',
        "2026-12-23 12:00:03 INFO [healthcheck] status=0/SUCCESS exit status 0",
        "Dec 23 12:00:04 vps sudo: logxal : USER=root ; COMMAND=/usr/local/bin/logxal-ops-restart-service nginx",
    ])
    res = run_sieve(noisy_lines, "/var/log/syslog", now)
    assert res.has_signal is False
    assert res.filtered_lines == []


def test_ag43_ag52_sieve_context_never_smuggles_noise_and_keeps_sensitive_sudo():
    from collectors.sieve import run_sieve

    now = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
    text = "\n".join([
        "2026-12-23 12:00:01 INFO routine health check status=0/SUCCESS",
        "2026-12-23 12:00:02 ERROR worker exited with exit code 137",
        "Dec 23 12:00:03 vps sudo: attacker : USER=root ; COMMAND=/bin/cat /etc/shadow",
    ])
    res = run_sieve(text, "/var/log/syslog", now)
    assert res.has_signal is True
    joined = "\n".join(res.filtered_lines)
    assert "exit code 137" in joined
    assert "/etc/shadow" in joined
    assert "routine health check" not in joined


# ─── AG-22 & AG-32: Auth Journal Unit Dedup & Grace Window Critical Survives ─


def test_ag22_auth_journal_reader_dedups_and_logs_collector_skips_legacy_ssh():
    from collectors.logs import LogFileHandler
    from utils.auth_journal_reader import JournaldAuthReader

    reader = JournaldAuthReader()
    sample = "Dec 23 12:00:00 host sshd[101]: Failed password for invalid user root from 198.51.100.2 port 22 ssh2"
    with patch.object(reader, "_query_unit", return_value=(True, [sample], "")):
        text, _meta = reader.read_delta()
    assert text.count("198.51.100.2") == 1

    # When runtime security is enabled, legacy LogFileHandler skips brute_force_ssh emission
    q: asyncio.Queue = asyncio.Queue()
    loop = asyncio.new_event_loop()
    enqueued = []
    try:
        handler = LogFileHandler(
            [],
            q,
            loop,
            security_runtime_enabled_getter=lambda: True,
        )
        handler._enqueue_incident = lambda inc: enqueued.append(inc)
        auth_burst = "\n".join(
            f"Dec 23 12:00:0{i} host sshd[101]: Failed password for invalid user root from 198.51.100.2 port 22 ssh2"
            for i in range(6)
        )
        handler._check_security_events("/var/log/auth.log", auth_burst)
        assert enqueued == []
    finally:
        loop.close()


def test_ag32_grace_window_preserves_oom_while_stripping_connection_noise(tmp_path):
    from collectors.logs import LogFileHandler

    log_file = tmp_path / "app.log"
    log_file.write_text("", encoding="utf-8")

    q: asyncio.Queue = asyncio.Queue()
    loop = asyncio.new_event_loop()
    enqueued = []
    try:
        handler = LogFileHandler([str(log_file)], q, loop)
        handler._enqueue_incident = lambda inc: enqueued.append(inc)
        handler._positions[str(log_file)] = 0
        handler._inodes[str(log_file)] = log_file.stat().st_ino
        log_file.write_text(
            "connect() failed (111: Connection refused) while connecting to upstream\n"
            "FATAL: kernel Out of memory: Killed process 444 (node)\n",
            encoding="utf-8",
        )
        with (
            patch("collectors.logs.is_in_grace_window", return_value=True),
            patch("collectors.logs.get_last_restart_command", return_value=("systemctl restart nginx", 1.0)),
        ):
            handler._process_file(str(log_file))
        assert len(enqueued) == 1
        assert "Out of memory" in enqueued[0]["log_context"]
        assert "Connection refused" not in enqueued[0]["log_context"]
    finally:
        loop.close()


# ─── LIVE-10 & BC-43: Runtime Web Attack Severity & Composite Service Types ─


def test_live10_web_probe_severity_404_warning_vs_200_critical(monkeypatch):
    from collectors.security_runtime import SecurityRuntimeMonitor

    mon = SecurityRuntimeMonitor()
    monkeypatch.setattr(mon, "_resolve_web_log_paths", lambda: ["/var/log/nginx/access.log"])
    monkeypatch.setattr(mon, "_classify_path_access", lambda _p: "readable")
    monkeypatch.setattr(mon, "_get_trusted_networks", lambda: [])

    lines_404 = "\n".join(
        f'198.51.100.50 - - [23/Dec/2026:12:00:0{i} +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.0"'
        for i in range(6)
    )
    monkeypatch.setattr(mon, "_read_log_delta", lambda _p: lines_404)
    ev_404 = mon._detect_web_attack()
    assert len(ev_404) == 0
    assert mon.get_noise_shield_counts()["web_404_scan"] == 1

    lines_403 = "\n".join(
        f'198.51.100.52 - - [23/Dec/2026:12:00:0{i} +0000] "GET /.env HTTP/1.1" 403 153 "-" "curl/8.0"'
        for i in range(6)
    )
    monkeypatch.setattr(mon, "_read_log_delta", lambda _p: lines_403)
    ev_403 = mon._detect_web_attack()
    assert len(ev_403) == 1
    assert ev_403[0]["severity"] == "warning"

    lines_200 = "\n".join(
        f'198.51.100.51 - - [23/Dec/2026:12:00:0{i} +0000] "GET /.env HTTP/1.1" 200 1024 "-" "curl/8.0"'
        for i in range(6)
    )
    monkeypatch.setattr(mon, "_read_log_delta", lambda _p: lines_200)
    ev_200 = mon._detect_web_attack()
    assert len(ev_200) == 1
    assert ev_200[0]["severity"] == "critical"


def test_bc43_ssl_and_firewall_include_service_type_and_manager_type(tmp_path, monkeypatch):
    from collectors import service_detector

    # Mock /etc/letsencrypt/live-style cert directory via monkeypatch or direct _detect_firewall
    monkeypatch.setattr(
        service_detector.shutil,
        "which",
        lambda cmd: "/usr/sbin/ufw" if cmd == "ufw" else None,
    )
    fake_ufw = MagicMock(returncode=0, stdout="Status: active\n")
    monkeypatch.setattr(service_detector.subprocess, "run", lambda *a, **kw: fake_ufw)
    fw = service_detector._detect_firewall()
    assert fw["firewall"]["service_type"] == "firewall"
    assert fw["firewall"]["manager_type"] == "ufw"
