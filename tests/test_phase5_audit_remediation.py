"""Phase 5 audit remediation regression tests for logxal-agent (Workstream 5A)."""

from __future__ import annotations

import asyncio
import inspect
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

AGENT_ROOT = Path(__file__).resolve().parents[1]


def _agent_config():
    return SimpleNamespace(
        server_id="11111111-1111-1111-1111-111111111111",
        api_url="https" + "://api.logxal.com",
        server_token="srv-secret-tok-123",
        agent_version="1.2.3",
        watched_log_paths=[],
    )


def test_logxal_067_connect_kwargs_includes_hmac_headers():
    from utils import ws_client

    cfg = _agent_config()
    kwargs = ws_client._connect_kwargs(cfg)
    headers = kwargs.get("additional_headers") or kwargs.get("extra_headers") or {}
    assert headers.get("Authorization") == f"Bearer {cfg.server_token}"
    assert headers.get("X-Logxal-Timestamp")
    assert headers.get("X-Logxal-Signature")


@pytest.mark.asyncio
async def test_logxal_067_disconnect_revoked_halts_loop_without_fallback(monkeypatch):
    from utils import ws_client

    frames = iter([json.dumps({"type": "disconnect_revoked", "reason": "server_deleted"})])
    closed = {"flag": False}

    class _FakeWS:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def send(self, payload: str):
            return None

        async def recv(self) -> str:
            return next(frames)

        async def close(self):
            closed["flag"] = True

    poll_spy = AsyncMock(side_effect=AssertionError("Must not poll fallback after disconnect_revoked"))
    monkeypatch.setattr(ws_client, "_poll_fallback", poll_spy)
    monkeypatch.setattr(ws_client.websockets, "connect", lambda *a, **kw: _FakeWS())

    run_event = asyncio.Event()
    run_event.set()

    await asyncio.wait_for(ws_client.command_channel_loop(object(), _agent_config(), run_event), timeout=5.0)
    assert closed["flag"] is True
    assert not run_event.is_set()
    poll_spy.assert_not_awaited()


def test_logxal_067_heartbeat_reaps_or_detaches_update_launcher():
    hb_src = (AGENT_ROOT / "reporters" / "heartbeat.py").read_text(encoding="utf-8")
    assert '"systemd-run"' not in hb_src
    assert "'systemd-run'" not in hb_src
    assert "/opt/logxal/logxal-agent/update.sh" in hb_src
    assert "start_new_session=True" in hb_src
    assert "proc.wait" in hb_src
    assert "returncode" in hb_src


def test_logxal_063_compose_validator_rejects_build_ssh_and_wrapper_snapshots(tmp_path):
    import sys

    sudoers_dir = AGENT_ROOT / "sudoers-ops"
    sys.path.insert(0, str(sudoers_dir))
    try:
        import _validate_compose as vc
    finally:
        sys.path.remove(str(sudoers_dir))

    with pytest.raises(vc.ComposeValidationError, match="build.ssh"):
        vc._validate_build_config(
            "web",
            {"context": ".", "ssh": ["default"]},
            str(tmp_path),
            (str(tmp_path),),
        )

    deploy_sh = (sudoers_dir / "op_docker_deploy.sh").read_text(encoding="utf-8")
    assert "O_NOFOLLOW" in deploy_sh
    assert "COMPOSE_SNAP_DIR" in deploy_sh
    assert "chmod 0700" in deploy_sh
    assert "--project-directory" in deploy_sh


def test_logxal_065_backup_wrapper_rejects_var_lib_wildcard_and_hardens_tar():
    backup_sh_path = AGENT_ROOT / "sudoers-ops" / "op_backup_ops.sh"
    backup_sh = backup_sh_path.read_text(encoding="utf-8")

    # Blanket /var/lib/* must no longer appear in the allowlist case
    assert "|/var/lib/*|" not in backup_sh
    assert (
        "--no-same-owner --no-same-permissions" in backup_sh
        or "O_NOFOLLOW" in backup_sh
    )
    assert "Unsafe archive member path" in backup_sh

    # Verify _validate_host_target_path rejects /var/lib/docker/overlay2 and /var/lib/postgresql
    for bad_path in ("/var/lib/docker/overlay2/abc", "/var/lib/postgresql/16/main"):
        proc = subprocess.run(
            ["bash", str(backup_sh_path), "dump-sqlite", "--target", bad_path, "--output", "/var/lib/logxal/tmp/out.db"],
            capture_output=True,
            text=True,
            shell=False,
        )
        assert proc.returncode != 0


def test_logxal_068_metrics_loop_flushes_before_bounded_stack_health():
    from reporters import metrics as metrics_mod

    src = inspect.getsource(metrics_mod.metrics_loop)
    flush_idx = src.find("should_flush_pre")
    health_idx = src.find("check_stack_health")
    assert flush_idx != -1 and health_idx != -1
    assert flush_idx < health_idx
    assert "asyncio.wait_for" in src
