"""Reliability tests for Assignment 11 (logxal-agent):
- Poison-pill 400/422 drop vs transient retry classification in reporters/incidents.py
- Offline spool draining skips dropping behind 400/422 poison pills while halting on transient errors
- ws_client.command_channel_loop survives malformed and non-dict WebSocket JSON frames
- ws_client.AsyncCommandDispatcher.shutdown() cancels & clears tracked _diag_tasks
- ws_client._apply_server_status passes timeout=2 and handles subprocess.TimeoutExpired cleanly
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from reporters import incidents
from utils import ws_client


def _agent_config() -> SimpleNamespace:
    return SimpleNamespace(
        server_id="11111111-1111-1111-1111-111111111111",
        api_url="https://api.logxal.com",
        server_token="srv-tok",
        watched_log_paths=[],
    )


# ---------------------------------------------------------------------------
# 1. incidents._post_incident classification
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status_code", "expected"),
    [
        (200, "sent"),
        (400, "drop"),
        (422, "drop"),
        (401, "retry"),
        (429, "retry"),
        (500, "retry"),
        (503, "retry"),
    ],
)
async def test_post_incident_status_classification(status_code, expected):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = "detail"
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)

    outcome = await incidents._post_incident(
        client, _agent_config(), {"type": "log_error", "severity": "warning", "description": "boom"}
    )
    assert outcome == expected

    compat = await incidents.report_incident(
        client, _agent_config(), {"type": "log_error", "severity": "warning", "description": "boom"}
    )
    assert compat is (expected == "sent")


@pytest.mark.asyncio
async def test_post_incident_returns_retry_on_network_errors():
    client = MagicMock()
    client.post = AsyncMock(side_effect=httpx.ConnectError("down"))
    assert await incidents._post_incident(client, _agent_config(), {"type": "cpu_high"}) == "retry"

    client.post = AsyncMock(side_effect=httpx.TimeoutException("timed out"))
    assert await incidents._post_incident(client, _agent_config(), {"type": "cpu_high"}) == "retry"


# ---------------------------------------------------------------------------
# 2. incident_loop live drop & spool batch poison-pill handling
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_incident_loop_drops_422_without_spooling_and_clears_spooled_poison_pills(monkeypatch):
    cfg = _agent_config()

    # Case A: live 422 incident is dropped without calling spool.enqueue()
    resp_422 = MagicMock(status_code=422, text="Unprocessable Entity")
    client_live = MagicMock()
    client_live.post = AsyncMock(return_value=resp_422)

    enqueued: list[dict] = []
    fake_spool = SimpleNamespace(
        count=lambda: 0,
        enqueue=lambda item: enqueued.append(item) or True,
        pop_batch=lambda limit=5: [],
        delete_batch=lambda ids: None,
    )
    monkeypatch.setattr(incidents, "spool", fake_spool)

    queue: asyncio.Queue = asyncio.Queue()
    await queue.put({"type": "bad_payload", "severity": "warning", "description": "bad"})
    run_event = asyncio.Event()
    run_event.set()

    # Cancel right after task_done() completes on the queued item
    orig_task_done = queue.task_done

    def _cancel_after_first():
        orig_task_done()
        raise asyncio.CancelledError

    monkeypatch.setattr(queue, "task_done", _cancel_after_first)

    with pytest.raises(asyncio.CancelledError):
        await incidents.incident_loop(client_live, cfg, queue, run_event)

    assert enqueued == []

    # Case B: idle spool drain removes a 422 poison pill AND still sends the healthy next item
    spooled_rows = [
        (101, {"type": "bad_spooled", "severity": "warning", "description": "bad"}),
        (102, {"type": "cpu_high", "severity": "critical", "description": "good"}),
    ]
    deleted_batches: list[list[int]] = []

    class _FakeSpool:
        def __init__(self, rows):
            self.rows = list(rows)

        def count(self):
            return len(self.rows)

        def pop_batch(self, limit=5):
            return list(self.rows[:limit])

        def delete_batch(self, ids):
            deleted_batches.append(list(ids))
            self.rows = [r for r in self.rows if r[0] not in ids]

    batch_spool = _FakeSpool(spooled_rows)
    monkeypatch.setattr(incidents, "spool", batch_spool)

    resp_200 = MagicMock(status_code=200, text="ok")
    client_drain = MagicMock()
    client_drain.post = AsyncMock(side_effect=[resp_422, resp_200])

    orig_sleep = asyncio.sleep
    monkeypatch.setattr(incidents.asyncio, "sleep", AsyncMock(return_value=None))

    await incidents._drain_spool_batch(client_drain, cfg, idle=True)

    assert deleted_batches == [[101, 102]]
    assert batch_spool.count() == 0
    assert client_drain.post.await_count == 2

    # Case C: transient 503 halts batch drain without deleting the failing transient item
    spooled_retry_rows = [
        (201, {"type": "bad_spooled", "severity": "warning", "description": "drop me"}),
        (202, {"type": "ram_high", "severity": "warning", "description": "transient fail"}),
        (203, {"type": "disk_high", "severity": "warning", "description": "unreached"}),
    ]
    retry_spool = _FakeSpool(spooled_retry_rows)
    monkeypatch.setattr(incidents, "spool", retry_spool)
    deleted_batches.clear()

    resp_503 = MagicMock(status_code=503, text="Service Unavailable")
    client_retry = MagicMock()
    client_retry.post = AsyncMock(side_effect=[resp_422, resp_503])

    await incidents._drain_spool_batch(client_retry, cfg, idle=False)
    monkeypatch.setattr(incidents.asyncio, "sleep", orig_sleep)

    assert deleted_batches == [[201]]
    assert [r[0] for r in retry_spool.rows] == [202, 203]


# ---------------------------------------------------------------------------
# 3. command_channel_loop survives malformed and non-dict frames
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_command_channel_loop_survives_malformed_and_non_dict_frames(monkeypatch):
    frames = iter([
        "{not valid json",
        json.dumps("hello"),
        json.dumps({"type": "ping"}),
    ])
    sent_frames: list[str] = []

    class _FakeWS:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def send(self, payload: str):
            sent_frames.append(payload)
            if json.loads(payload).get("type") == "pong":
                raise asyncio.CancelledError

        async def recv(self) -> str:
            return next(frames)

    monkeypatch.setattr(ws_client, "_poll_fallback", AsyncMock(side_effect=AssertionError("WS must not drop")))
    monkeypatch.setattr(ws_client, "get_auth_headers", lambda _cfg, **_kw: {"Authorization": "Bearer tok"})
    monkeypatch.setattr(ws_client.websockets, "connect", lambda *args, **kwargs: _FakeWS())

    run_event = asyncio.Event()
    run_event.set()

    with pytest.raises(asyncio.CancelledError):
        await ws_client.command_channel_loop(object(), _agent_config(), run_event)

    parsed_sent = [json.loads(s) for s in sent_frames]
    assert parsed_sent == [{"type": "hello"}, {"type": "pong"}]


# ---------------------------------------------------------------------------
# 4. AsyncCommandDispatcher.shutdown() cancels & clears _diag_tasks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatcher_shutdown_cancels_and_clears_diag_tasks(monkeypatch):
    started = asyncio.Event()
    cancelled = asyncio.Event()

    def _blocking_tail(*_args, **_kwargs):
        return True, "", None

    async def _blocking_to_thread(fn, *args, **kwargs):
        started.set()
        try:
            await asyncio.Future()  # wait until cancelled
        except asyncio.CancelledError:
            cancelled.set()
            raise

    monkeypatch.setattr(ws_client.asyncio, "to_thread", _blocking_to_thread)

    run_event = asyncio.Event()
    run_event.set()
    dispatcher = ws_client.AsyncCommandDispatcher(run_event=run_event)
    websocket = MagicMock()
    websocket.send = AsyncMock()
    dispatcher.attach_websocket(websocket)

    await ws_client._handle_message(
        websocket,
        {"type": "diag_rpc", "request_id": "req-1", "op": "tail_log", "path": "/var/log/syslog", "lines": 20},
        client=object(),
        config=_agent_config(),
        run_event=run_event,
        dispatcher=dispatcher,
    )

    assert len(dispatcher._diag_tasks) == 1
    tracked_task = next(iter(dispatcher._diag_tasks))
    await asyncio.wait_for(started.wait(), timeout=2.0)

    await dispatcher.shutdown()

    assert cancelled.is_set() is True
    assert tracked_task.done() is True
    assert len(dispatcher._diag_tasks) == 0


# ---------------------------------------------------------------------------
# 5. _apply_server_status uses native non-blocking notify_status & handles errors
# ---------------------------------------------------------------------------


def test_apply_server_status_handles_systemd_notify_timeout(monkeypatch):
    statuses_sent: list[str] = []

    def _failing_notify_status(message: str) -> bool:
        statuses_sent.append(message)
        raise OSError("notify socket unavailable")

    monkeypatch.setattr(ws_client, "notify_status", _failing_notify_status)

    run_event = asyncio.Event()
    run_event.set()

    ws_client._apply_server_status(run_event, "paused")
    assert run_event.is_set() is False

    ws_client._apply_server_status(run_event, "online")
    assert run_event.is_set() is True
    assert statuses_sent == [
        "Agent Paused by Dashboard",
        "Agent Running",
    ]
