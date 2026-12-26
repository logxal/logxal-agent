import asyncio

import pytest

from utils import ws_client


class DummyConfig:
    def __init__(self):
        self.config_payloads = []

    def update_from_backend(self, payload):
        self.config_payloads.append(payload)


class DummySocket:
    def __init__(self):
        self.sent = []

    async def send(self, payload):
        self.sent.append(payload)


@pytest.mark.asyncio
async def test_handle_bootstrap_updates_config_and_processes_commands(monkeypatch):
    seen_commands = []

    async def fake_process_command(client, config, command):
        seen_commands.append(command["command_id"])

    monkeypatch.setattr(ws_client, "process_command", fake_process_command)
    monkeypatch.setattr(ws_client, "_cache_config", lambda payload: None)

    run_event = asyncio.Event()
    run_event.set()
    config = DummyConfig()

    await ws_client._handle_message(
        DummySocket(),
        {
            "type": "bootstrap",
            "server_status": "paused",
            "config": {"monitored_ports": [80]},
            "commands": [{"command_id": "cmd-1"}],
        },
        client=object(),
        config=config,
        run_event=run_event,
    )

    assert config.config_payloads == [{"monitored_ports": [80]}]
    assert seen_commands == ["cmd-1"]
    assert run_event.is_set() is False


@pytest.mark.asyncio
async def test_handle_ping_replies_with_pong():
    websocket = DummySocket()
    run_event = asyncio.Event()
    run_event.set()

    await ws_client._handle_message(
        websocket,
        {"type": "ping"},
        client=object(),
        config=DummyConfig(),
        run_event=run_event,
    )

    assert websocket.sent == ['{"type": "pong"}']


@pytest.mark.asyncio
async def test_diag_rpc_uses_dispatcher_lock_and_readonly_container_probe(monkeypatch):
    import json
    import subprocess
    from types import SimpleNamespace

    websocket = DummySocket()
    run_event = asyncio.Event()
    dispatcher = ws_client.AsyncCommandDispatcher(run_event=run_event)
    dispatcher.attach_websocket(websocket)

    # Paused state uses lock cleanly
    await ws_client._handle_message(
        websocket,
        {"type": "diag_rpc", "request_id": "req-paused", "op": "tail_log"},
        client=object(),
        config=DummyConfig(),
        run_event=run_event,
        dispatcher=dispatcher,
    )
    assert len(websocket.sent) == 1
    assert json.loads(websocket.sent[0])["error_code"] == "AGENT_PAUSED"

    # Non-root container health_probe prefers sudoers op_docker_readonly.sh when present
    run_event.set()
    seen_cmds = []
    responses = iter([
        SimpleNamespace(returncode=0, stdout="running|healthy\n", stderr=""),
        SimpleNamespace(returncode=0, stdout="running|unhealthy\n", stderr=""),
    ])

    def fake_run(cmd, **kwargs):
        seen_cmds.append(cmd)
        return next(responses)

    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setattr(ws_client.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        ws_client.os.path,
        "isfile",
        lambda p: p == "/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh",
    )

    await ws_client._handle_message(
        websocket,
        {"type": "diag_rpc", "request_id": "req-probe", "op": "health_probe", "probe_type": "container_status", "target": "web-1"},
        client=object(),
        config=DummyConfig(),
        run_event=run_event,
        dispatcher=dispatcher,
    )
    await asyncio.sleep(0.05)

    expected_fmt = "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}"
    assert len(seen_cmds) == 1
    assert seen_cmds[0] == [
        "sudo",
        "-n",
        "/opt/logxal/logxal-agent/sudoers-ops/op_docker_readonly.sh",
        "inspect",
        "-f",
        expected_fmt,
        "web-1",
    ]
    probe_reply = json.loads(websocket.sent[-1])
    assert probe_reply["ok"] is True
    assert probe_reply["data"]["healthy"] is True
    assert probe_reply["data"]["state"] == "running (healthy)"

    # Running but unhealthy container must report healthy=False
    await ws_client._handle_message(
        websocket,
        {"type": "diag_rpc", "request_id": "req-probe-unhealthy", "op": "health_probe", "probe_type": "container_status", "target": "web-1"},
        client=object(),
        config=DummyConfig(),
        run_event=run_event,
        dispatcher=dispatcher,
    )
    await asyncio.sleep(0.05)

    unhealthy_reply = json.loads(websocket.sent[-1])
    assert unhealthy_reply["ok"] is True
    assert unhealthy_reply["data"]["healthy"] is False
    assert unhealthy_reply["data"]["state"] == "running (unhealthy)"


def test_safe_log_search_severity_avoids_err_substring_false_positives(tmp_path, monkeypatch):
    import os
    from executor import safe_log_reader
    from executor.safe_log_reader import search_safe_log

    log_dir = tmp_path / "logs"
    log_dir.mkdir()
    monkeypatch.setattr(
        safe_log_reader,
        "ALLOWED_LOG_PREFIXES",
        (str(log_dir) + "/", os.path.realpath(log_dir) + "/"),
    )

    log_file = log_dir / "app.log"
    log_file.write_text(
        "\n".join(
            [
                "2026-12-03T00:00:01Z INFO server started cleanly",
                "2026-12-03T00:00:02Z DEBUG stderr redirection initialized",
                "2026-12-03T00:00:03Z [WARN] upstream latency elevated",
                "2026-12-03T00:00:04Z [ERR] database connection refused",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ok_err, content_err, err_msg = search_safe_log(
        str(log_file),
        severity="error",
        watched_paths=[str(log_file)],
        require_watched_membership=False,
    )
    assert ok_err is True and err_msg == ""
    assert "INFO server started cleanly" not in content_err
    assert "stderr redirection initialized" not in content_err
    assert "[ERR] database connection refused" in content_err


@pytest.mark.asyncio
async def test_diag_rpc_timeout_sends_explicit_timeout_error_code(monkeypatch):
    import json
    from types import SimpleNamespace
    from utils import diag_inspectors

    def slow_inspect(_args):
        import time
        time.sleep(0.2)
        return {"ok": True, "data": {}}

    monkeypatch.setattr(ws_client, "DIAG_OP_TIMEOUT_SECONDS", 0.01)
    monkeypatch.setattr(diag_inspectors, "inspect_processes", slow_inspect)
    monkeypatch.setattr(ws_client, "inspect_processes", slow_inspect)

    run_event = asyncio.Event()
    run_event.set()
    cfg = SimpleNamespace(remote_actions_disabled=False, watched_log_paths=[])

    class _TimeoutWebsocket:
        def __init__(self):
            self.sent: list[str] = []

        async def send(self, msg: str):
            self.sent.append(msg)

    # 1. With AsyncCommandDispatcher background path
    ws_bg = _TimeoutWebsocket()
    dispatcher = ws_client.AsyncCommandDispatcher(run_event=run_event)
    await ws_client._handle_message(
        ws_bg,
        {"type": "diag_rpc", "request_id": "req-to-bg", "op": "inspect_processes"},
        client=object(),
        config=cfg,
        run_event=run_event,
        dispatcher=dispatcher,
    )
    if dispatcher._diag_tasks:
        await asyncio.gather(*list(dispatcher._diag_tasks), return_exceptions=True)
    reply_bg = json.loads(ws_bg.sent[-1])
    assert reply_bg["ok"] is False
    assert reply_bg["request_id"] == "req-to-bg"
    assert reply_bg["error_code"] == "TIMEOUT"
    assert reply_bg["error"] == "Diagnostic RPC 'inspect_processes' timed out"
    await dispatcher.shutdown()

    # 2. Without dispatcher (direct await path)
    ws_direct = _TimeoutWebsocket()
    await ws_client._handle_message(
        ws_direct,
        {"type": "diag_rpc", "request_id": "req-to-direct", "op": "inspect_processes"},
        client=object(),
        config=cfg,
        run_event=run_event,
        dispatcher=None,
    )
    reply_direct = json.loads(ws_direct.sent[-1])
    assert reply_direct["ok"] is False
    assert reply_direct["request_id"] == "req-to-direct"
    assert reply_direct["error_code"] == "TIMEOUT"
    assert reply_direct["error"] == "Diagnostic RPC 'inspect_processes' timed out"


