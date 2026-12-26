"""Phase P1 regression tests for lease/result retries, log batching, proxy hardening, and whitelist safety."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import deploy_runner, poller, whitelist  # noqa: E402
from executor.runner import CommandResult  # noqa: E402


@pytest.mark.asyncio
async def test_report_result_retries_transient_errors_and_stops_on_4xx():
    cmd_res = CommandResult(
        exit_code=0,
        stdout="ok",
        stderr="",
        executed_at="2026-12-01T00:00:00Z",
        execution_duration_ms=10,
        success=True,
    )

    client = MagicMock()
    client.post = AsyncMock(
        side_effect=[
            RuntimeError("temporary socket drop"),
            SimpleNamespace(status_code=503),
            SimpleNamespace(status_code=200),
        ]
    )
    with patch("executor.poller.asyncio.sleep", new=AsyncMock()):
        await poller.report_result(client, "cmd-1", "tok-1", cmd_res, lease_token="lease-1")
    assert client.post.await_count == 3

    client_400 = MagicMock()
    client_400.post = AsyncMock(return_value=SimpleNamespace(status_code=400))
    await poller.report_result(client_400, "cmd-2", "tok-2", cmd_res, lease_token="lease-2")
    assert client_400.post.await_count == 1


@pytest.mark.asyncio
async def test_command_lease_loop_survives_single_blip_and_stops_after_two_consecutive_failures():
    stop_event = asyncio.Event()
    calls = 0

    async def fake_renew(*_args):
        nonlocal calls
        calls += 1
        # Call 1..3 fail (1 interval miss), Call 4 succeeds (resets), Call 5..10 fail (2 misses -> exits)
        return calls == 4

    with (
        patch.object(poller, "CLAIM_RENEW_INTERVAL_SECONDS", 0.01),
        patch.object(poller, "renew_command_lease", side_effect=fake_renew),
        patch("executor.poller.asyncio.sleep", new=AsyncMock()),
    ):
        # Also shorten 1.0s backoff waits inside _command_lease_loop
        real_wait_for = asyncio.wait_for

        async def fast_wait_for(coro, timeout=None):
            return await real_wait_for(coro, timeout=min(float(timeout or 0.01), 0.01))

        with patch("executor.poller.asyncio.wait_for", side_effect=fast_wait_for):
            await poller._command_lease_loop(MagicMock(), "cmd-1", "tok-1", "lease-1", stop_event)

    # 3 attempts (miss 1) + 1 attempt (reset) + 3 attempts (miss 2) + 3 attempts (miss 3 -> exit)
    assert calls >= 7


@pytest.mark.asyncio
async def test_run_exec_batches_rapid_stdout_chunks_into_bounded_frames():
    py_script = (
        "import sys, time\n"
        "for i in range(20):\n"
        "    sys.stdout.write(f'line-{i:02d} ' + ('a' * 120) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    time.sleep(0.005)\n"
    )
    batches: list[str] = []

    async def on_log(chunk: str) -> None:
        batches.append(chunk)

    rc, out = await deploy_runner._run_exec([sys.executable, "-c", py_script], on_log=on_log, timeout=15)
    assert rc == 0
    joined = "".join(batches)
    assert "line-00 " in joined and "line-19 " in joined
    # 20 rapid lines must be coalesced into far fewer callbacks (not 1 POST per line)
    assert len(batches) <= 5


def test_caddy_reload_no_apt_and_certbot_flock_present():
    caddy_reload = (AGENT_DIR / "sudoers-ops" / "op_caddy_reload.sh").read_text(encoding="utf-8")
    assert "apt-get install" not in caddy_reload
    assert "grep -Eq '^[[:space:]]*import" in caddy_reload

    op_ssltls = (AGENT_DIR / "sudoers-ops" / "op_ssltls.sh").read_text(encoding="utf-8")
    assert "flock -w" in op_ssltls


@pytest.mark.asyncio
async def test_nginx_preview_skips_certbot_acme_issuance():
    priv_calls: list[tuple[str, ...]] = []

    async def fake_priv(script: str, *args: str, **_kwargs):
        priv_calls.append((script, *args))
        return 0, "ok"

    with (
        patch.object(deploy_runner, "_ensure_acme_webroot", return_value="/opt/logxal-proxy/acme"),
        patch.object(deploy_runner, "_check_nginx_domain_conflict"),
        patch.object(deploy_runner, "_write_privileged_proxy_file", new=AsyncMock()),
        patch.object(deploy_runner, "_certbot_cert_present", new=AsyncMock(return_value=False)),
        patch.object(deploy_runner, "_run_privileged_op", side_effect=fake_priv),
    ):
        res = await deploy_runner._provision_nginx_site(
            app_name="demo",
            route_host="demo-1-2-3-4.sslip.io",
            routes=[{"port": 25001, "paths": ["/"]}],
            tls_email="ops@example.com",
        )

    assert res["ssl_active"] is False
    assert res["effective_url"] == "http://demo-1-2-3-4.sslip.io"
    assert not any(c[0] in ("op_ssltls.sh", "op_install_certbot.sh") for c in priv_calls)


@pytest.mark.asyncio
async def test_caddy_host_runs_caddy_test_before_reload_and_rolls_back_on_error():
    priv_calls: list[str] = []

    async def fake_priv(script: str, *args: str, **_kwargs):
        priv_calls.append(script)
        if script == "op_caddy_test.sh":
            return 1, "caddyfile syntax error"
        return 0, "ok"

    with (
        patch.object(deploy_runner, "_write_privileged_proxy_file", new=AsyncMock()),
        patch.object(deploy_runner, "_restore_or_cleanup_staged_file", new=AsyncMock()) as mock_restore,
        patch.object(deploy_runner, "_run_privileged_op", side_effect=fake_priv),
        pytest.raises(RuntimeError, match="Host Caddy validation failed"),
    ):
        await deploy_runner._provision_caddy_host_site(
            app_name="caddy-app",
            route_host="app.example.com",
            routes=[{"port": 25010, "paths": ["/"]}],
            tls_email="ops@example.com",
        )

    assert priv_calls == ["op_caddy_test.sh"]
    assert "op_caddy_reload.sh" not in priv_calls
    mock_restore.assert_awaited_once()


@pytest.mark.asyncio
async def test_direct_cutover_restores_previous_slot_on_candidate_port_health_failure():
    calls: list[list[str]] = []

    async def fake_exec(args, **_kwargs):
        calls.append(list(args))
        return 0, "ok"

    # Pass initial loopback probe (#1), fail promoted :port probe (#2)
    probe_results = [(True, "HTTP 200"), (False, "connection refused")]

    with (
        patch.object(deploy_runner, "APPS_ROOT", "/opt/logxal-apps"),
        patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="free")),
        patch.object(deploy_runner, "_probe_container_health", new=AsyncMock(side_effect=probe_results)),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        pytest.raises(RuntimeError, match="previous slot restored"),
    ):
        await deploy_runner._blue_green_cutover(
            app_name="direct-app",
            image_tag="logxal-direct-app:v2",
            port=8080,
            active_slot="blue",
            route_host=None,
            tls_email=None,
            env_file_content=None,
            memory_limit="512m",
            cpu_limit=0.5,
            healthcheck_path="/health",
            healthcheck_timeout_s=20,
            proxy_mode="direct",
        )

    flat = [" ".join(c) for c in calls]
    assert "docker start logxal-direct-app-blue" in flat
    # Previous blue container must NOT be deleted when restoring
    assert "docker rm -f logxal-direct-app-blue" not in flat


def test_whitelist_blocks_redirect_smuggling_and_inline_env_file_bypasses():
    bad_cmds = [
        "df -h >/tmp/out;id",
        "ls /opt/logxal-apps/app > /tmp/foo;whoami",
        "docker compose --env-file=/etc/logxal/secrets.env up -d",
        "docker compose --env-file /etc/logxal/secrets.env up -d",
        "docker compose -f=/etc/shadow up -d",
        "docker compose --project-directory=/etc config",
    ]
    for cmd in bad_cmds:
        ok, _ = whitelist.is_command_whitelisted(cmd, ["df -h", "ls"])
        assert ok is False, f"Expected malicious command to be blocked: {cmd}"

    good_cmds = [
        "df -h 2>/dev/null",
        "df -h 2>/dev/null || true",
        "ls /opt/logxal-apps/app",
        "docker compose -f /opt/logxal-apps/app/docker-compose.yml up -d",
        "docker compose --env-file=/opt/logxal-apps/app/.env -f=/opt/logxal-apps/app/docker-compose.yml up -d",
    ]
    for cmd in good_cmds:
        ok, reason = whitelist.is_command_whitelisted(cmd, ["df -h", "ls"])
        assert ok is True, f"Expected safe command {cmd} to be allowed, got: {reason}"
