"""Tests for Drain template mining, 3-class traffic-independent app impact detection, and per-signature log cooldowns."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from types import SimpleNamespace

from collectors import app_impact, security_runtime
from collectors.logs import LogFileHandler
from utils import restart_grace
from utils.drain_miner import DrainTemplateMiner


def _drain_loop(loop: asyncio.AbstractEventLoop) -> None:
    loop.run_until_complete(asyncio.sleep(0))


def test_drain_miner_clustering_lru_and_json_persistence(tmp_path):
    miner = DrainTemplateMiner(max_clusters=4)
    line1 = "2026-12-25 10:00:00 Checkout failed for cus_AAA111111 order ord_9911 user1@a.com"
    line2 = "2026-12-25 10:01:00 Checkout failed for cus_BBB222222 order ord_8822 user2@b.com"

    r1 = miner.add_log_message(line1, namespace="app")
    r2 = miner.add_log_message(line2, namespace="app")
    assert r1.is_new_template is True
    assert r2.is_new_template is False
    assert r1.cluster_id == r2.cluster_id
    assert r2.template == "<TS> Checkout failed for <ID> order <*> <EMAIL>"
    assert r2.cluster_size == 2

    # LRU eviction strictly enforces max_clusters
    for idx in range(10):
        miner.add_log_message(f"Distinct event_{idx} code alpha_{idx} extra_{idx}", namespace="app")
    assert miner.cluster_count() <= 4

    # JSON snapshot save/load round-trips cleanly and recovers safely from corrupt JSON
    snap_path = tmp_path / "drain.json"
    assert miner.save_snapshot(str(snap_path), force=True) is True
    miner2 = DrainTemplateMiner(max_clusters=4)
    assert miner2.load_snapshot(str(snap_path)) is True
    assert miner2.cluster_count() == miner.cluster_count()

    bad_path = tmp_path / "corrupt.json"
    bad_path.write_text("{not valid json", encoding="utf-8")
    assert miner2.load_snapshot(str(bad_path)) is False


def test_class_a_structural_fires_critical_immediately():
    windows: dict[str, deque[float]] = {}
    cooldowns: dict = {}

    for line in (
        'StripeAuthenticationError: Invalid API Key provided',
        '{"provider": "Safepay", "status": 403, "error": "invalid_api_key"}',
        'SMTPAuthenticationError: 535 Authentication credentials invalid',
        'asyncpg.exceptions.UndefinedColumnError: column "users.plan_tier" does not exist',
    ):
        m, hold = app_impact.evaluate_app_impact(
            [line],
            "/var/log/syslog",
            now_ts=100.0,
            pattern_windows=windows,
            escalate_cooldowns=cooldowns,
        )
        assert m is not None
        assert hold is False
        assert m.failure_class == "class_a_structural"
        assert m.severity == "critical"
        assert m.trigger_reason == "fatal_config"


def test_class_b_hold_warn_at_2_and_escalate_bypass_at_5():
    windows: dict[str, deque[float]] = {}
    cooldowns: dict = {}
    line = ['{"event": "paddle_checkout_failed", "status": 502, "order": "ord_1"}']

    # Hit #1 held
    m1, h1 = app_impact.evaluate_app_impact(line, "/var/log/app.log", now_ts=0.0, pattern_windows=windows, escalate_cooldowns=cooldowns)
    assert m1 is None and h1 is True

    # Hit #2 at 12m -> warning
    m2, h2 = app_impact.evaluate_app_impact(
        ['{"event": "paddle_checkout_failed", "status": 502, "order": "ord_2"}'],
        "/var/log/app.log",
        now_ts=720.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m2 is not None and h2 is False
    assert m2.failure_class == "class_b_core_transient"
    assert m2.severity == "warning"

    # Hits #3, #4 within 300s cooldown still suppressed
    for t in (740.0, 760.0):
        mx, hx = app_impact.evaluate_app_impact(
            ['{"event": "paddle_checkout_failed", "status": 502, "order": "ord_x"}'],
            "/var/log/app.log",
            now_ts=t,
            pattern_windows=windows,
            escalate_cooldowns=cooldowns,
        )
        assert mx is None and hx is True

    # Hit #5 inside 15m -> bypasses 300s cooldown immediately with escalated_to_critical!
    m5, h5 = app_impact.evaluate_app_impact(
        ['{"event": "paddle_checkout_failed", "status": 502, "order": "ord_5"}'],
        "/var/log/app.log",
        now_ts=780.0,
        pattern_windows=windows,
        escalate_cooldowns=cooldowns,
    )
    assert m5 is not None and h5 is False
    assert m5.severity == "critical"
    assert m5.trigger_reason == "escalated_to_critical"
    assert m5.count_in_window == 5


def test_class_c_no_blip1_leak_and_logs_pipeline_holds_isolated_502(tmp_path):
    app_log = tmp_path / "app.log"
    app_log.write_text("", encoding="utf-8")

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = LogFileHandler([str(app_log)], q, loop)
        with open(app_log, "a", encoding="utf-8") as fh:
            fh.write('INFO uvicorn.access - "GET /api/items HTTP/1.1" 502 Bad Gateway\n')
        handler._process_file(str(app_log))
        _drain_loop(loop)
        # Fix #1 leak: isolated 502 must emit ZERO log_error incidents
        assert q.qsize() == 0
    finally:
        loop.close()


def test_class_c_high_traffic_ratio_and_low_traffic_post_restart(tmp_path):
    windows: dict[str, deque[float]] = {}
    cooldowns: dict = {}

    # High traffic (10,000 reqs, 4 x 504 = 0.04%) -> 4 hits in 5m do NOT alert
    low_rate_stats = {"total_requests": 10000, "status_5xx": 4, "error_rate_pct": 0.04, "available": True}
    line = ['uvicorn.error: upstream 504 timeout']
    for i in range(4):
        m, h = app_impact.evaluate_app_impact(
            line,
            "/var/log/nginx/error.log",
            now_ts=100.0 + i * 10,
            pattern_windows=windows,
            escalate_cooldowns=cooldowns,
            http_traffic_stats=low_rate_stats,
        )
        assert m is None and h is True

    # High traffic (100 reqs, 3 x 504 = 3.0%) -> fires warning
    windows2: dict[str, deque[float]] = {}
    cooldowns2: dict = {}
    high_rate_stats = {"total_requests": 100, "status_5xx": 3, "error_rate_pct": 3.0, "available": True}
    m_warn, _ = app_impact.evaluate_app_impact(
        line,
        "/var/log/nginx/error.log",
        now_ts=200.0,
        pattern_windows=windows2,
        escalate_cooldowns=cooldowns2,
        http_traffic_stats=high_rate_stats,
    )
    assert m_warn is not None
    assert m_warn.failure_class == "class_c_runtime_5xx"
    assert m_warn.severity == "warning"
    assert m_warn.trigger_reason == "rate_threshold_met"
    assert m_warn.error_rate_pct == 3.0

    # Post-restart low-traffic tightening: 2 x 500 in 15m -> fires warning + attaches post_restart_context
    restart_grace._last_restart_monotonic = time.monotonic() - 180.0
    restart_grace._last_restart_command = "uvicorn.service"
    ctx = restart_grace.get_post_restart_context()
    assert ctx is not None and ctx["active"] is True and ctx["service"] == "uvicorn.service"

    windows3: dict[str, deque[float]] = {}
    cooldowns3: dict = {}
    m_p1, _ = app_impact.evaluate_app_impact(
        ['INFO uvicorn.access - "POST /api/pay HTTP/1.1" 500'],
        "/var/log/app.log",
        now_ts=300.0,
        pattern_windows=windows3,
        escalate_cooldowns=cooldowns3,
        post_restart_active=True,
    )
    assert m_p1 is None
    m_p2, _ = app_impact.evaluate_app_impact(
        ['INFO uvicorn.access - "POST /api/pay HTTP/1.1" 500'],
        "/var/log/app.log",
        now_ts=330.0,
        pattern_windows=windows3,
        escalate_cooldowns=cooldowns3,
        post_restart_active=True,
    )
    assert m_p2 is not None and m_p2.severity == "warning"


def test_per_file_cooldown_blindspot_fixed_burst_cap_and_oom_bypass(tmp_path):
    app_log = tmp_path / "app.log"
    app_log.write_text("", encoding="utf-8")

    loop = asyncio.new_event_loop()
    q: asyncio.Queue = asyncio.Queue()
    try:
        handler = LogFileHandler([str(app_log)], q, loop)

        # Signature 1 at T=0s, distinct Signature 2 at T=1s -> BOTH emit (no 60s file block!)
        with open(app_log, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 10:00:00 ERROR worker failed opening alpha cache file\n")
        handler._process_file(str(app_log))
        with open(app_log, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 10:00:01 ERROR upstream beta socket timed out completely\n")
        handler._process_file(str(app_log))
        _drain_loop(loop)
        assert q.qsize() == 2

        # Duplicate of Signature 1 inside 120s is debounced
        with open(app_log, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 10:00:02 ERROR worker failed opening alpha cache file\n")
        handler._process_file(str(app_log))
        _drain_loop(loop)
        assert q.qsize() == 2

        # Fill up to 5 structurally distinct signatures in 60s, then confirm #6 non-critical is storm-capped
        distinct_msgs = (
            "2026-12-25 10:00:03 ERROR KeyError missing billing customer record",
            "2026-12-25 10:00:03 ERROR OSError disk read failure on nvme0n1",
            "2026-12-25 10:00:03 ERROR TimeoutError acquiring distributed lock",
            "2026-12-25 10:00:03 ERROR ValueError malformed webhook payload signature checksum",
        )
        for msg in distinct_msgs:
            with open(app_log, "a", encoding="utf-8") as fh:
                fh.write(msg + "\n")
            handler._process_file(str(app_log))
        _drain_loop(loop)
        assert q.qsize() == 5

        # OS emergency bypasses both blip hold and 5-sig file storm cap!
        with open(app_log, "a", encoding="utf-8") as fh:
            fh.write("2026-12-25 10:00:05 ERROR Out of memory: Killed process 991 (node)\n")
        handler._process_file(str(app_log))
        _drain_loop(loop)
        assert q.qsize() == 6
    finally:
        loop.close()


def test_security_runtime_rolling_5min_traffic_ring_excludes_synthetic_paths(tmp_path):
    security_runtime.reset_http_traffic_stats()
    now_epoch = time.time()
    # Record 97 200s + 3 502s (3.0%), plus 200 synthetic /agent/heartbeat calls that must be ignored
    for _ in range(97):
        security_runtime._record_http_traffic(200, "/api/checkout?token=abc", now_epoch)
    for _ in range(3):
        security_runtime._record_http_traffic(502, "/api/checkout", now_epoch)
    for _ in range(200):
        security_runtime._record_http_traffic(200, "/agent/heartbeat", now_epoch)
        security_runtime._record_http_traffic(200, "/healthz", now_epoch)

    stats = security_runtime.get_recent_http_traffic_stats(300, now_ts=now_epoch)
    assert stats["available"] is True
    assert stats["total_requests"] == 100
    assert stats["status_5xx"] == 3
    assert stats["error_rate_pct"] == 3.0
