"""
Unit tests for logxal Agent - Security Shell Sprint
Verifies that no subprocess execution uses shell=True, environment variables are sanitized,
metacharacters are rejected, and auto-update is executed securely with shell=False.
"""

from __future__ import annotations

import sys
import os
import asyncio
from unittest.mock import MagicMock, patch, AsyncMock

# Ensure the agent directory is in the Python path
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import pytest
from executor.runner import execute_command, SAFE_ENV
from executor.whitelist import is_command_whitelisted
from reporters.heartbeat import send_heartbeat


def _make_fake_popen_factory(captured: dict, *, stdout: bytes = b"test", stderr: bytes = b"", returncode: int = 0):
    import io

    def fake_popen(args, **kwargs):
        captured["args"] = args
        captured["kwargs"] = kwargs
        proc = MagicMock()
        proc.pid = 12345
        proc.returncode = returncode
        proc.stdout = io.BytesIO(stdout)
        proc.stderr = io.BytesIO(stderr)
        proc.wait.return_value = returncode
        return proc

    return fake_popen


def test_runner_uses_shell_false(monkeypatch):
    """Verify execute_command never passes shell=True"""
    captured = {}
    import executor.runner as runner_mod

    monkeypatch.setattr(runner_mod.subprocess, "Popen", _make_fake_popen_factory(captured))
    res = execute_command("df -h")

    assert res.success is True
    assert captured["kwargs"].get("shell") is False
    assert captured["kwargs"].get("stdin") is runner_mod.subprocess.DEVNULL


def test_runner_uses_safe_env(monkeypatch):
    """Verify only SAFE_ENV vars are passed, no inherited env"""
    captured = {}
    import executor.runner as runner_mod

    monkeypatch.setattr(runner_mod.subprocess, "Popen", _make_fake_popen_factory(captured))
    execute_command("df -h")

    env = captured["kwargs"].get("env")

    import sys
    import os
    expected_env = SAFE_ENV.copy()
    venv_bin = os.path.dirname(sys.executable)
    expected_env["PATH"] = f"{venv_bin}:{expected_env['PATH']}"
    assert env == expected_env
    assert "PATH" in env
    assert "LANG" in env
    assert len(env) == len(SAFE_ENV)


def test_metacharacter_rejection():
    """Verify commands with metacharacters are rejected before execution"""
    dangerous = ["ls | rm", "echo; rm -rf /", "cat && whoami", "echo `id`"]
    whitelist = ["ls", "echo", "cat", "df -h"]
    for cmd in dangerous:
        is_allowed, reason = is_command_whitelisted(cmd, whitelist)
        assert is_allowed is False
        assert "Blocked shell metacharacter" in reason


from asyncio import sleep as real_sleep

async def smart_sleep(delay, *args, **kwargs):
    if delay >= 1:
        return None
    await real_sleep(delay, *args, **kwargs)

@pytest.mark.asyncio
@patch("subprocess.Popen")
@patch("reporters.heartbeat.os.path.exists")
@patch("reporters.heartbeat._get_public_ip")
@patch("reporters.heartbeat.asyncio.sleep", new=smart_sleep)
async def test_auto_update_no_shell(mock_get_ip, mock_exists, mock_popen):
    """Verify auto-update uses subprocess.Popen with shell=False and start_new_session=True"""
    import subprocess as _sp

    mock_get_ip.return_value = "1.2.3.4"
    mock_exists.return_value = False  # scheduled file does not exist initially
    mock_popen.return_value.wait.return_value = 0
    mock_popen.return_value.returncode = 0

    from unittest.mock import AsyncMock
    mock_client = MagicMock()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "latest_agent_version": "1.0.5",
        "rollout_percentage": 100,
        "update_delay_seconds": 0,  # 0 delay for fast test execution
    }
    mock_client.post = AsyncMock(return_value=mock_resp)

    mock_config = MagicMock()
    mock_config.server_id = "test-server-id"
    mock_config.agent_version = "1.0.4"
    mock_config.server_token = "token"

    with patch("builtins.open", MagicMock()):
        # Call send_heartbeat, which triggers scheduling update
        await send_heartbeat(mock_client, mock_config, boot_time=0.0)

        # Give control to event loop to allow run_update_delayed task to execute
        await asyncio.sleep(0.05)

    mock_popen.assert_called_once()
    args, kwargs = mock_popen.call_args

    assert args[0] == ["sudo", "-n", "/opt/logxal/logxal-agent/update.sh", "1.0.5"]
    assert kwargs.get("shell") is False
    assert kwargs.get("start_new_session") is True
    assert kwargs.get("stdin") is _sp.DEVNULL
