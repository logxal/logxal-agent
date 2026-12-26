import importlib
import sys
import types

import pytest

fake_psutil = types.SimpleNamespace(
    cpu_percent=lambda interval=1: 0.0,
    virtual_memory=lambda: types.SimpleNamespace(percent=0.0),
    swap_memory=lambda: types.SimpleNamespace(percent=0.0),
    disk_partitions=lambda all=False: [],
    net_io_counters=lambda: types.SimpleNamespace(bytes_recv=0, bytes_sent=0),
    cpu_count=lambda logical=True: 1,
)
sys.modules.setdefault("psutil", fake_psutil)

send_metrics = importlib.import_module("reporters.metrics").send_metrics


class DummyConfig:
    server_id = "server-1"


class DummyResponse:
    status_code = 200
    text = ""


class DummyClient:
    def __init__(self):
        self.calls = []

    async def post(self, path, json):
        self.calls.append((path, json))
        return DummyResponse()


@pytest.mark.asyncio
async def test_send_metrics_batches_samples():
    client = DummyClient()
    payload = [
        {"timestamp": "2026-07-09T10:00:00+00:00", "cpu_pct": 10},
        {"timestamp": "2026-07-09T10:01:00+00:00", "cpu_pct": 20},
    ]

    ok = await send_metrics(client, DummyConfig(), payload)

    assert ok is True
    assert client.calls == [
        (
            "/agent/metrics",
            {
                "server_id": "server-1",
                "samples": payload,
            },
        )
    ]
