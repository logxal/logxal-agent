"""Phase 2 agent regression tests for Noise Shield accumulator and metrics transport."""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from reporters import metrics as metrics_mod
from utils import noise_shield


def test_noise_shield_accumulator_consume_and_restore():
    noise_shield.consume_noise_shield_delta()
    noise_shield.record_noise_shield_event("web_404_scan", 3)
    noise_shield.record_noise_shield_event("ssh_preauth_noise", 2)
    noise_shield.record_noise_shield_event("unknown_kind", 99)

    drained = noise_shield.consume_noise_shield_delta()
    assert drained == {"web_404_scan": 3, "ssh_preauth_noise": 2}
    assert noise_shield.consume_noise_shield_delta() == {}

    noise_shield.restore_noise_shield_delta(drained)
    assert noise_shield.consume_noise_shield_delta() == {"web_404_scan": 3, "ssh_preauth_noise": 2}


@pytest.mark.asyncio
async def test_metrics_compat_attaches_noise_shield_and_restores_on_failure(monkeypatch):
    noise_shield.consume_noise_shield_delta()
    noise_shield.record_noise_shield_event("web_404_scan", 4)

    sent_payloads: list[dict] = []

    class _FakeClient:
        async def post(self, path, json=None):
            sent_payloads.append(json)
            return SimpleNamespace(status_code=502, text="bad gateway")

    cfg = SimpleNamespace(server_id="srv-1")
    ok = await metrics_mod._send_metrics_compat(
        _FakeClient(),
        cfg,
        {"cpu_pct": 12.0},
        [],
    )
    assert ok is False
    assert sent_payloads[-1]["noise_shield_counts"] == {"web_404_scan": 4}
    # Failed flush must restore counts cleanly so telemetry is not lost
    assert noise_shield.consume_noise_shield_delta() == {"web_404_scan": 4}
