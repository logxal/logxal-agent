"""Metrics flush regression tests for Assignment 13 (logxal-agent):
- metrics_loop flushes buffered_metrics immediately on a single cycle when pm2_incidents is non-empty,
  even while len(buffered_metrics) < METRICS_BATCH_SIZE and all other incident lists are empty.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from reporters import metrics as metrics_mod


@pytest.mark.asyncio
async def test_metrics_loop_flushes_immediately_on_pm2_incidents(monkeypatch):
    sample = {
        "cpu_pct": 14.2,
        "ram_pct": 42.0,
        "swap_pct": 0.0,
        "disk_pct": 25.0,
        "load_avg_1": 0.2,
    }
    pm2_down = [
        {
            "type": "process_down",
            "severity": "critical",
            "process_name": "pm2:api-worker",
            "description": "PM2 app api-worker is errored",
        }
    ]

    monkeypatch.setattr(metrics_mod, "collect_metrics", lambda: dict(sample))
    monkeypatch.setattr(metrics_mod, "get_cpu_count", lambda: 4)
    monkeypatch.setattr(metrics_mod, "evaluate_thresholds", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(metrics_mod, "check_processes", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(metrics_mod, "check_docker_containers", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(metrics_mod, "check_pm2_apps", lambda *_args, **_kwargs: list(pm2_down))
    monkeypatch.setattr(metrics_mod, "check_ports", lambda *_args, **_kwargs: [])
    monkeypatch.setattr(metrics_mod, "check_stack_health", lambda *_args, **_kwargs: [])

    sent_payloads: list = []

    async def _fake_send_metrics(_client, _config, payload):
        sent_payloads.append(payload)
        return True

    monkeypatch.setattr(metrics_mod, "send_metrics", _fake_send_metrics)

    # Exit cleanly after the single cycle
    monkeypatch.setattr(metrics_mod.asyncio, "sleep", AsyncMock(side_effect=asyncio.CancelledError))

    tracker = MagicMock()
    tracker._consecutive = {}
    tracker.should_report.return_value = True
    tracker.check_storm.return_value = False

    cfg = SimpleNamespace(
        monitored_processes=["pm2:api-worker"],
        monitored_ports=[],
        service_identities=[],
    )
    incident_queue: asyncio.Queue = asyncio.Queue()
    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await metrics_mod.metrics_loop(
            client=object(),
            config=cfg,
            tracker=tracker,
            incident_queue=incident_queue,
            run_event=run_event,
            interval=60,
        )

    assert len(sent_payloads) == 1
    assert isinstance(sent_payloads[0], dict)
    assert sent_payloads[0]["cpu_pct"] == 14.2
    assert incident_queue.qsize() == 1
