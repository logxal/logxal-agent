"""Regression tests for Audit & Roadmap Phase 2 Agent Hardening (SEC-05, PERF-01, REL-07, EDGE-01)."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from executor.whitelist import is_command_whitelisted
from reporters import heartbeat


AGENT_DIR = Path(__file__).resolve().parents[1]


def test_sec05_op_docker_deploy_and_whitelist_constrain_docker_run():
    wrapper = AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh"
    bad_argvs = [
        ["run", "--rm", "eviluser/backdoor:latest", "sh"],
        ["run", "--rm", "-v", "/opt/logxal-apps/demo:/app", "alpine", "sh"],
        ["run", "alpine", "id"],  # missing --rm or -d
    ]
    for argv in bad_argvs:
        proc = subprocess.run(["bash", str(wrapper), *argv], capture_output=True, text=True)
        assert proc.returncode != 0, f"op_docker_deploy.sh unexpectedly allowed {argv}"
        cmd_str = "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh " + " ".join(argv)
        ok, _ = is_command_whitelisted(cmd_str, [])
        assert not ok, f"whitelist.py unexpectedly allowed {cmd_str}"

    # Approved local logxal-* image or --network=none :ro helper must pass whitelist
    ok_local, _ = is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh run -d --env-file /var/lib/logxal/tmp/logxal_run_demo_123 logxal-demo:sha1",
        [],
    )
    assert ok_local is True
    ok_ro, _ = is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh run --rm --network=none -v /opt/logxal-apps/demo:/src:ro alpine ls",
        [],
    )
    assert ok_ro is True


@pytest.mark.asyncio
async def test_rel07_heartbeat_schedules_single_retry_on_429():
    resp_429 = MagicMock()
    resp_429.status_code = 429
    resp_429.headers = {"Retry-After": "5"}

    resp_200 = MagicMock()
    resp_200.status_code = 200
    resp_200.json.return_value = {}

    client = MagicMock()
    client.post = AsyncMock(side_effect=[resp_429, resp_200])

    cfg = MagicMock()
    cfg.server_id = "srv-1"
    cfg.agent_version = "1.0.10"
    cfg.server_token = "tok"

    heartbeat._pending_429_retry_task = None
    with patch("reporters.heartbeat.asyncio.sleep", new=AsyncMock()) as sleep_mock:
        await heartbeat.send_heartbeat(client, cfg, boot_time=0.0)
        if heartbeat._pending_429_retry_task is not None:
            await heartbeat._pending_429_retry_task

    assert client.post.await_count == 2
    sleep_mock.assert_awaited_once_with(5)


def test_edge01_harden_and_bundled_docker_ufw_guard():
    harden_sh = (AGENT_DIR / "harden.sh").read_text(encoding="utf-8")
    audit_sh = (AGENT_DIR / "audit.sh").read_text(encoding="utf-8")
    guard_sh = AGENT_DIR / "setup-docker-ufw-guard.sh"

    assert guard_sh.is_file()
    assert "/opt/logxal/logxal-agent/setup-docker-ufw-guard.sh" in audit_sh
    assert "_restore_ufw_snapshot" in harden_sh
    assert "--preserve-ports" in harden_sh
    assert "PRIOR_UFW_ACTIVE" in harden_sh
