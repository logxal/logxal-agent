"""Phase 1 agent tests: host inventory, non-blocking WS dispatcher, cancel_command, streaming runner."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from collectors.system import collect_host_inventory
from executor.runner import execute_command_streaming
from utils.ws_client import AsyncCommandDispatcher, _handle_message


def test_collect_host_inventory_returns_valid_metrics():
    inv = collect_host_inventory()
    assert isinstance(inv["total_ram_mb"], int) and inv["total_ram_mb"] > 0
    assert isinstance(inv["available_ram_mb"], int) and inv["available_ram_mb"] >= 0
    assert isinstance(inv["swap_total_mb"], int) and inv["swap_total_mb"] >= 0
    assert isinstance(inv["cpu_cores"], int) and inv["cpu_cores"] >= 1
    assert isinstance(inv["disk_total_gb"], float) and inv["disk_total_gb"] > 0
    assert isinstance(inv["disk_free_gb"], float) and inv["disk_free_gb"] >= 0
    assert inv["detected_proxy"] in {"caddy_docker", "nginx_host", "caddy_host", "none"}


@pytest.mark.asyncio
async def test_execute_command_streaming_chunks_and_respects_shell_false():
    chunks: list[tuple[str, int]] = []

    async def on_chunk(text: str, seq: int) -> None:
        chunks.append((text, seq))

    cmd = f"{sys.executable} -c \"print('line-one'); print('line-two')\""
    result = await execute_command_streaming(
        cmd,
        timeout_seconds=10,
        on_chunk=on_chunk,
        flush_interval_seconds=0.05,
        flush_max_bytes=16,
    )

    assert result.success is True
    assert result.exit_code == 0
    combined = "".join(c for c, _ in chunks)
    assert "line-one" in combined
    assert "line-two" in combined
    assert len(chunks) >= 1


@pytest.mark.asyncio
async def test_execute_command_streaming_cancels_promptly():
    cancel_event = asyncio.Event()
    cmd = f"{sys.executable} -c \"import time; time.sleep(30)\""

    async def trigger_cancel() -> None:
        await asyncio.sleep(0.2)
        cancel_event.set()

    canceller = asyncio.create_task(trigger_cancel())
    start = time.monotonic()
    result = await execute_command_streaming(
        cmd,
        timeout_seconds=20,
        cancel_event=cancel_event,
        flush_interval_seconds=0.05,
    )
    elapsed = time.monotonic() - start
    await canceller

    assert result.success is False
    assert result.error == "cancelled"
    assert elapsed < 3.0


@pytest.mark.asyncio
async def test_ws_dispatcher_does_not_block_ping_during_long_command():
    """Long-running command dispatched over WS must NOT block concurrent ping/pong or cancel."""
    dispatcher = AsyncCommandDispatcher(max_concurrent_commands=2, max_concurrent_builds=1)
    ws = AsyncMock()
    client = AsyncMock()
    config = MagicMock()
    run_event = asyncio.Event()
    run_event.set()

    started = asyncio.Event()
    cancelled_seen = asyncio.Event()

    async def slow_process_command(_client, _cfg, _cmd, *, log_sender=None, cancel_event=None):
        started.set()
        assert cancel_event is not None
        await cancel_event.wait()
        cancelled_seen.set()

    with patch("utils.ws_client.process_command", side_effect=slow_process_command):
        # Dispatch long-running command via WS frame — must return immediately without awaiting completion
        t0 = time.monotonic()
        await _handle_message(
            ws,
            {"type": "command", "command": {"command_id": "cmd-1", "command_text": "sleep 60"}},
            client,
            config,
            run_event,
            dispatcher=dispatcher,
        )
        assert (time.monotonic() - t0) < 0.2
        await asyncio.wait_for(started.wait(), timeout=1.0)

        # Ping frame must be answered immediately while cmd-1 is running
        await _handle_message(ws, {"type": "ping"}, client, config, run_event, dispatcher=dispatcher)
        ws.send.assert_awaited_with(json.dumps({"type": "pong"}))

        # Cancel frame must signal cmd-1's cancel_event immediately
        await _handle_message(
            ws,
            {"type": "cancel_command", "command_id": "cmd-1"},
            client,
            config,
            run_event,
            dispatcher=dispatcher,
        )
        await asyncio.wait_for(cancelled_seen.wait(), timeout=1.0)

    await dispatcher.shutdown()
