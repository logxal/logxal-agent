"""Phase 1 (Logxal v2 Roadmap) regression tests for logxal-agent improvements."""

from __future__ import annotations

import asyncio
import os
import sys
import time
from collections import deque
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from collectors import app_impact
from collectors.logs import LogFileHandler
from collectors.sieve import run_sieve
from utils import diag_inspectors, restart_grace, ws_client


def _now():
    return datetime.now(timezone.utc)


def test_app_impact_fatal_vs_pattern_and_client_auth_exclusion():
    windows: dict[str, deque[float]] = {}
    cooldowns: dict[str, float] = {}

    # 1. Inbound client expired-JWT 401/403 must NOT escalate
    m_inbound, hold_in = app_impact.evaluate_app_impact(
        ['198.51.100.10 - - [25/Dec/2026:10:00:00] "GET /api/billing/invoice HTTP/1.1" 403 92'],
        "/var/log/syslog",
        now_ts=100.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m_inbound is None
    assert hold_in is False

    # 2. Interactive psql typo must NOT escalate
    m_psql, _ = app_impact.evaluate_app_impact(
        ['postgres@postgres ERROR: column "foo" does not exist'],
        "/var/log/postgresql/postgresql-16-main.log",
        now_ts=101.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m_psql is None

    # 3. Single transient checkout error holds blip #1; occurrence #2 within 5 min escalates critically
    transient_line = ['{"event": "paddle_checkout_failed", "status": 502, "logger": "services.billing"}']
    m1, hold1 = app_impact.evaluate_app_impact(
        transient_line,
        "/var/log/syslog",
        now_ts=200.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m1 is None
    assert hold1 is True

    m2, hold2 = app_impact.evaluate_app_impact(
        transient_line,
        "/var/log/syslog",
        now_ts=230.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m2 is not None
    assert hold2 is False
    assert m2.category == "payment_billing"
    assert m2.failure_class == "class_b_core_transient"
    assert m2.trigger_reason == "pattern_threshold_met"
    assert m2.count_in_window == 2
    assert m2.severity == "warning"

    # 4. Outbound fatal config auth failure escalates IMMEDIATELY at occurrence >= 1
    fatal_line = [
        '{"status": 403, "body": "{\\"error\\":{\\"code\\":\\"authentication_malformed\\"}}", "event": "paddle_checkout_failed", "logger": "services.billing"}'
    ]
    m_fatal, _ = app_impact.evaluate_app_impact(
        fatal_line,
        "/var/log/syslog",
        now_ts=300.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m_fatal is not None
    assert m_fatal.category == "payment_billing"
    assert m_fatal.trigger_reason == "fatal_config"
    assert m_fatal.severity == "critical"


def _drain_loop(loop: asyncio.AbstractEventLoop) -> None:
    loop.run_until_complete(asyncio.sleep(0))


def test_app_impact_second_occurrence_bypasses_per_file_cooldown(tmp_path):
    syslog_path = tmp_path / "syslog"
    syslog_path.write_text("", encoding="utf-8")

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = LogFileHandler([str(syslog_path)], q, loop)
        # First unrelated warning puts file on 60s cooldown
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 10:00:00 ERROR random app error\n")
        handler._process_file(str(syslog_path))
        _drain_loop(loop)
        assert q.qsize() == 1
        _first = q.get_nowait()

        # Now send occurrence #1 and #2 of paddle_checkout_failed 502 while 60s file cooldown is active
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write('2026-12-25 10:00:05 ERROR {"event": "paddle_checkout_failed", "status": 502}\n')
        handler._process_file(str(syslog_path))
        _drain_loop(loop)
        assert q.qsize() == 0  # isolated transient blip #1 held

        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write('2026-12-25 10:00:10 ERROR {"event": "paddle_checkout_failed", "status": 502}\n')
        handler._process_file(str(syslog_path))
        _drain_loop(loop)
        assert q.qsize() == 1
        escalated = q.get_nowait()
        assert escalated["severity"] == "warning"
        assert escalated["metrics_snapshot"]["app_impact"]["category"] == "payment_billing"
        assert escalated["metrics_snapshot"]["app_impact"]["failure_class"] == "class_b_core_transient"
        assert escalated["metrics_snapshot"]["app_impact"]["trigger_reason"] == "pattern_threshold_met"
    finally:
        loop.close()


def test_maintenance_grace_detects_process_and_preserves_oom_and_app_impact(tmp_path, monkeypatch):
    syslog_path = tmp_path / "syslog"
    syslog_path.write_text("", encoding="utf-8")

    fake_procs = [SimpleNamespace(info={"name": "unattended-upgr", "cmdline": ["/usr/bin/unattended-upgrade"]})]
    monkeypatch.setattr(restart_grace.psutil, "process_iter", lambda _attrs=None: fake_procs)
    monkeypatch.setattr(restart_grace, "_last_pkg_check_monotonic", 0.0)
    monkeypatch.setattr(restart_grace, "_last_pkg_check_active", False)
    monkeypatch.setattr(restart_grace, "_last_restart_monotonic", None)

    assert restart_grace.is_in_grace_window() is True

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = LogFileHandler([str(syslog_path)], q, loop)
        # Transient connection refused + apt-helper timeout should be suppressed
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 06:54:37 ERROR apt-helper: E: Sub-process /lib/systemd/systemd-networkd-wait-online returned an error code (1)\n")
            fh.write("2026-12-25 06:55:41 ERROR connect() failed (111: Connection refused) while connecting to upstream\n")
        handler._process_file(str(syslog_path))
        _drain_loop(loop)
        assert q.qsize() == 0

        # OOM and app_impact must NEVER be suppressed even during active maintenance
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 06:55:45 kernel: Out of memory: Killed process 999 (node)\n")
        handler._process_file(str(syslog_path))
        _drain_loop(loop)
        assert q.qsize() == 1
        assert q.get_nowait()["severity"] == "critical"
    finally:
        loop.close()


def test_mass_systemd_restart_triggers_maintenance_grace(monkeypatch):
    monkeypatch.setattr(restart_grace, "_last_restart_monotonic", None)
    restart_grace._recent_unit_restarts.clear()

    assert restart_grace.record_service_restart("cron.service") is False
    assert restart_grace.record_service_restart("nginx.service") is False
    assert restart_grace.record_service_restart("redis-server.service") is True


def test_sieve_discards_ssh_protocol_mismatch_and_redis_overcommit():
    raw = "\n".join(
        [
            "2026-12-25T06:23:45Z host sshd[2449216]: error: Protocol major versions differ: 2 vs. 1",
            "2026-12-25T06:23:46Z host sshd[2449217]: padding error: need 436 block 8 mod 4 [preauth]",
            "2026-12-25T06:23:47Z host sshd[2449218]: ssh_dispatch_run_fatal: Connection from 198.51.100.1 port 45558: message authentication code incorrect [preauth]",
            "2916037:M 25 Dec 2026 06:55:43.633 # WARNING Memory overcommit must be enabled! Without it, a background save or replication may fail.",
        ]
    )
    res = run_sieve(raw, "/var/log/syslog", _now())
    assert res.has_signal is False


def test_syslog_dedup_and_nginx_self_agent_skip(tmp_path):
    syslog_path = tmp_path / "syslog"
    redis_path = tmp_path / "redis-server.log"
    nginx_err = tmp_path / "nginx" / "error.log"
    nginx_err.parent.mkdir()
    syslog_path.write_text("", encoding="utf-8")
    redis_path.write_text("", encoding="utf-8")
    nginx_err.write_text("", encoding="utf-8")

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = LogFileHandler([str(syslog_path), str(redis_path), str(nginx_err)], q, loop)
        # Syslog entry from redis-server skipped when dedicated redis-server.log is watched
        with open(syslog_path, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 06:55:43 redis-server[123]: ERROR Background saving error\n")
        handler._process_file(str(syslog_path))
        assert q.qsize() == 0

        # Nginx upstream 111 solely for /agent/heartbeat ignored
        with open(nginx_err, "a", encoding="utf-8") as fh:
            fh.write('2026/12/25 06:55:41 [error] 1#1: *1 connect() failed (111: Connection refused), request: "POST /agent/heartbeat HTTP/2.0"\n')
        handler._process_file(str(nginx_err))
        assert q.qsize() == 0
    finally:
        loop.close()


@pytest.mark.asyncio
async def test_inspect_journal_shared_timeout_budget_and_ws_wait_for(monkeypatch):
    monkeypatch.setattr(diag_inspectors, "DIAG_OP_TIMEOUT_SECONDS", 0.08)
    monkeypatch.setattr(diag_inspectors.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(diag_inspectors.os.path, "isfile", lambda _p: True)

    class _SlowProc:
        returncode = 1

        async def communicate(self):
            await asyncio.sleep(0.06)
            return b"", b"permission denied"

        def kill(self):
            return None

        async def wait(self):
            return 0

    calls = 0

    async def _fake_exec(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        return _SlowProc()

    monkeypatch.setattr(diag_inspectors.asyncio, "create_subprocess_exec", _fake_exec)
    t0 = time.monotonic()
    res = await diag_inspectors.inspect_journal({"unit": "nginx", "lines": 20})
    elapsed = time.monotonic() - t0
    assert res["ok"] is False
    assert res["error_code"] == "TIMEOUT"
    # Should stay bounded near single budget (~0.08s), NOT 2x
    assert elapsed < 0.14
    assert calls == 1

    # ws_client.py:508 also enforces asyncio.wait_for around inspect_journal
    import json

    monkeypatch.setattr(ws_client, "DIAG_OP_TIMEOUT_SECONDS", 0.02)

    async def _hang_journal(_args):
        await asyncio.sleep(1.0)
        return {"ok": True}

    monkeypatch.setattr(ws_client, "inspect_journal", _hang_journal)
    sent: list[dict] = []

    class _FakeWS:
        async def send(self, raw: str):
            sent.append(json.loads(raw))

    ev = asyncio.Event()
    ev.set()
    await ws_client._handle_message(
        _FakeWS(),
        {"type": "diag_rpc", "request_id": "r1", "op": "inspect_journal", "unit": "nginx"},
        client=MagicMock(),
        config=SimpleNamespace(remote_actions_disabled=False),
        run_event=ev,
    )
    assert len(sent) == 1
    assert sent[0]["ok"] is False
    assert sent[0]["error_code"] == "TIMEOUT"
