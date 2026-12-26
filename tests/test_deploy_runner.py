"""Phase 2 agent tests: Caddy Docker Proxy + :ro socket proxy, Railpack/Dockerfile mode, Blue/Green & rollback."""

from __future__ import annotations

import json
import os
import tempfile
from unittest.mock import AsyncMock, patch

import pytest

from executor.deploy_runner import (
    detect_build_mode,
    execute_deploy_job,
    render_proxy_compose_yaml,
    validate_app_root,
    validate_route_host,
)


def test_proxy_compose_enforces_readonly_socket_proxy_and_hardening():
    yml = render_proxy_compose_yaml()
    assert "/var/run/docker.sock:/var/run/docker.sock:ro" in yml
    assert 'POST: "0"' in yml
    assert 'EXEC: "0"' in yml
    assert "read_only: true" in yml
    assert "internal: true" in yml
    assert "DOCKER_HOST: tcp://logxal-socket-proxy:2375" in yml
    assert ":latest" not in yml


def test_deploy_runner_validators_block_traversal_and_logxal_domains():
    with pytest.raises(ValueError):
        validate_app_root("/etc/passwd")
    with pytest.raises(ValueError):
        validate_app_root("/opt/logxal-apps/../../etc")
    with pytest.raises(ValueError):
        validate_route_host("evil.logxal.com")
    with pytest.raises(ValueError):
        validate_route_host("logxal.io")
    assert validate_route_host("app-203-0-113-10.sslip.io") == "app-203-0-113-10.sslip.io"


def test_detect_build_mode_priority():
    with tempfile.TemporaryDirectory() as tmp:
        assert detect_build_mode(tmp) == "railpack"
        with open(os.path.join(tmp, "Dockerfile"), "w") as f:
            f.write("FROM alpine:3.20\n")
        assert detect_build_mode(tmp) == "dockerfile"
        with open(os.path.join(tmp, "docker-compose.yml"), "w") as f:
            f.write("services: {}\n")
        assert detect_build_mode(tmp, stack_type="docker_compose") == "compose"


@pytest.mark.asyncio
async def test_blue_green_failed_candidate_never_stops_active_slot():
    """If candidate fails healthcheck, ONLY candidate is removed; active slot is NEVER stopped."""
    docker_calls: list[list[str]] = []

    async def fake_run_exec(args, **_kwargs):
        docker_calls.append(list(args))
        return 0, ""

    with (
        patch("executor.deploy_runner._run_exec", side_effect=fake_run_exec),
        patch("executor.deploy_runner._probe_container_health", new=AsyncMock(return_value=(False, "HTTP 500"))),
    ):
        res = await execute_deploy_job(
            {
                "action": "rollback_cached_image",
                "app_name": "shop-api",
                "image_tag": "logxal/shop-api:abc1234-deadbeef",
                "port": 3000,
                "active_slot": "blue",
                "route_host": "shop-api-203-0-113-10.sslip.io",
                "memory_limit": "1280m",
                "cpu_limit": 1.5,
            }
        )

    assert res.success is False
    assert "previous slot 'blue' kept live" in res.stderr
    # Active container logxal-shop-api-blue must NEVER appear in docker stop/rm calls
    stopped_or_removed = [
        c for c in docker_calls if len(c) >= 2 and c[0] == "docker" and c[1] in ("stop", "rm")
    ]
    assert all("logxal-shop-api-blue" not in c for c in stopped_or_removed)
    assert any("logxal-shop-api-green" in c for c in stopped_or_removed)


@pytest.mark.asyncio
async def test_fast_cached_image_rollback_succeeds_without_rebuild():
    """Cached local image rollback flips blue -> green directly without docker build."""
    docker_calls: list[list[str]] = []

    async def fake_run_exec(args, **_kwargs):
        docker_calls.append(list(args))
        return 0, ""

    with (
        patch("executor.deploy_runner._run_exec", side_effect=fake_run_exec),
        patch("executor.deploy_runner._probe_container_health", new=AsyncMock(return_value=(True, "HTTP 200"))),
        patch("executor.deploy_runner.asyncio.sleep", new=AsyncMock()),
    ):
        res = await execute_deploy_job(
            {
                "action": "rollback_cached_image",
                "app_name": "shop-api",
                "image_tag": "logxal/shop-api:abc1234-11223344",
                "port": 3000,
                "active_slot": "blue",
                "route_host": "shop-api-203-0-113-10.sslip.io",
                "memory_limit": "1280m",
                "cpu_limit": 1.5,
            }
        )

    assert res.success is True
    data = json.loads(res.stdout)
    assert data["fast_rollback"] is True
    assert data["active_slot"] == "green"
    # Zero buildx/railpack commands executed during cached rollback
    assert not any("buildx" in c for c in docker_calls)
    # Old blue slot stopped AFTER green promoted
    assert any(c[:3] == ["docker", "stop", "-t"] and "logxal-shop-api-blue" in c for c in docker_calls)
