"""Reliability & FIPS compatibility tests for Assignment 12 (reporters/heartbeat.py):
- _is_update_schedule_active returns True for fresh locks, unlinks & returns False for stale (>15m) or missing locks
- send_heartbeat clears a stale lock, schedules delayed update task in _pending_update_tasks, and uses SHA-256 rollout hash
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from reporters import heartbeat


def _agent_config(**overrides) -> SimpleNamespace:
    data = {
        "server_id": "11111111-1111-1111-1111-111111111111",
        "server_token": "srv-tok",
        "agent_version": "1.0.8",
        "update_from_backend": MagicMock(),
        "update_from_backend_called": False,
    }
    data.update(overrides)
    return SimpleNamespace(
        server_id=data["server_id"],
        server_token=data["server_token"],
        agent_version=data["agent_version"],
        update_from_backend=MagicMock(),
    )


def test_is_update_schedule_active_handles_missing_fresh_and_stale_locks(tmp_path):
    missing_file = tmp_path / "missing.scheduled"
    assert heartbeat._is_update_schedule_active(str(missing_file)) is False

    fresh_file = tmp_path / "fresh.scheduled"
    fresh_file.write_text("1.0.9")
    assert heartbeat._is_update_schedule_active(str(fresh_file), max_age_seconds=900) is True
    assert fresh_file.exists() is True

    stale_file = tmp_path / "stale.scheduled"
    stale_file.write_text("1.0.8")
    old_ts = time.time() - 1200  # 20 minutes old (> 900s)
    os.utime(stale_file, (old_ts, old_ts))

    assert heartbeat._is_update_schedule_active(str(stale_file), max_age_seconds=900) is False
    assert stale_file.exists() is False


@pytest.mark.asyncio
async def test_send_heartbeat_recovers_stale_lock_tracks_task_and_uses_sha256(monkeypatch, tmp_path):
    sched_file = tmp_path / "logxal-update.scheduled"
    sched_file.write_text("1.0.8")
    stale_ts = time.time() - 1800
    os.utime(sched_file, (stale_ts, stale_ts))

    monkeypatch.setattr(heartbeat, "_DEFAULT_UPDATE_SCHEDULE_FILE", str(sched_file))
    monkeypatch.setattr(heartbeat, "_get_public_ip", AsyncMock(return_value="203.0.113.10"))
    monkeypatch.setattr(heartbeat, "_safe_inventory", lambda: {})
    monkeypatch.setattr(
        hashlib,
        "md5",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("hashlib.md5 must not be called")),
    )

    resp = MagicMock(status_code=200)
    resp.json.return_value = {
        "latest_agent_version": "1.0.9",
        "rollout_percentage": 100,
        "update_delay_seconds": 30,
    }
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)

    heartbeat._pending_update_tasks.clear()
    await heartbeat.send_heartbeat(client, _agent_config(), boot_time=time.time() - 60)

    assert sched_file.exists() is True
    assert sched_file.read_text() == "1.0.9"
    assert len(heartbeat._pending_update_tasks) == 1

    # Clean up scheduled background sleep task cleanly
    for task in list(heartbeat._pending_update_tasks):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert len(heartbeat._pending_update_tasks) == 0


@pytest.mark.asyncio
async def test_auto_update_invokes_sudo_update_sh_with_devnull_fallback_and_logs_error(monkeypatch, tmp_path):
    import shutil
    import subprocess as _sp

    sched_file = tmp_path / "logxal-update.scheduled"
    monkeypatch.setattr(heartbeat, "_DEFAULT_UPDATE_SCHEDULE_FILE", str(sched_file))
    monkeypatch.setattr(heartbeat, "_get_public_ip", AsyncMock(return_value="203.0.113.10"))
    monkeypatch.setattr(heartbeat, "_safe_inventory", lambda: {})
    monkeypatch.setattr(shutil, "which", lambda _cmd: "/usr/bin/systemd-run")
    monkeypatch.setattr(heartbeat.asyncio, "sleep", AsyncMock(return_value=None))

    real_open = open

    def fake_open(path, mode="r", *args, **kwargs):
        if str(path) == "/var/log/logxal/logxal-update.log":
            raise PermissionError("read-only /var/log/logxal")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr("builtins.open", fake_open)

    popen_calls: list[tuple[list[str], dict]] = []
    lock_state_during_wait: list[bool] = []

    def fake_popen(cmd, **kwargs):
        popen_calls.append((cmd, kwargs))

        class _Proc:
            returncode = 2

            def wait(self):
                lock_state_during_wait.append(sched_file.exists())
                return 2

        return _Proc()

    monkeypatch.setattr(heartbeat.subprocess, "Popen", fake_popen)
    err_spy = MagicMock()
    monkeypatch.setattr(heartbeat.logger, "error", err_spy)

    resp = MagicMock(status_code=200)
    resp.json.return_value = {
        "latest_agent_version": "1.0.9",
        "rollout_percentage": 100,
        "update_delay_seconds": 0,
    }
    client = MagicMock()
    client.post = AsyncMock(return_value=resp)

    heartbeat._pending_update_tasks.clear()
    await heartbeat.send_heartbeat(client, _agent_config(), boot_time=time.time() - 60)
    await asyncio.gather(*list(heartbeat._pending_update_tasks))

    assert len(popen_calls) == 1
    assert lock_state_during_wait == [True]
    assert sched_file.exists() is False
    cmd, kwargs = popen_calls[0]
    assert cmd == ["sudo", "-n", "/opt/logxal/logxal-agent/update.sh", "1.0.9"]
    assert "systemd-run" not in cmd
    assert kwargs["shell"] is False
    assert kwargs["start_new_session"] is True
    assert kwargs["stdin"] is _sp.DEVNULL
    assert kwargs["stdout"] is _sp.DEVNULL
    assert kwargs["stderr"] is _sp.DEVNULL
    assert any(call.args and call.args[0] == "agent_update_failed" for call in err_spy.call_args_list)
