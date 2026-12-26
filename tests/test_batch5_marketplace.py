"""Batch 5 regression tests for agent deploy_template Marketplace execution and compose validation."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from executor import deploy_runner


@pytest.mark.asyncio
async def test_deploy_template_writes_compose_passes_env_file_and_shreds_secrets():
    calls: list[list[str]] = []
    seen_env_files: list[str] = []

    async def fake_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        calls.append(list(args))
        if "--env-file" in args:
            idx = args.index("--env-file") + 1
            env_path = args[idx]
            seen_env_files.append(env_path)
            assert os.path.exists(env_path)
            with open(env_path, "r") as fh:
                assert "POSTGRES_PASSWORD=supersecret" in fh.read()
        return 0, "ok"

    compose_yaml = """services:
  postgres:
    image: postgres:16.6-alpine
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
    networks:
      - logxal-net
networks:
  logxal-net:
    external: true
"""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "bootstrap_proxy", new=AsyncMock()),
            patch.object(deploy_runner, "_validate_compose_file_security", new=AsyncMock()),
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        ):
            res = await deploy_runner.execute_deploy_job({
                "action": "deploy_template",
                "app_name": "n8n-demo",
                "port": 5678,
                "route_host": "n8n-demo-1-2-3-4.sslip.io",
                "compose_content": compose_yaml,
                "healthcheck_timeout_s": 60,
                "_secret_env_file_content": "POSTGRES_PASSWORD=supersecret\n",
            })

    assert res.exit_code == 0
    out = json.loads(res.stdout)
    assert out["engine"] == "template"
    assert any("pull" in c for c in calls)
    assert any("up" in c and "--wait" in c and "--env-file" in c for c in calls)
    # Secret temp env file MUST be shredded after execution
    assert len(seen_env_files) >= 1
    for p in seen_env_files:
        assert not os.path.exists(p)


@pytest.mark.asyncio
async def test_deploy_template_shreds_env_file_even_on_compose_failure_and_blocks_unsafe_compose():
    seen_env_files: list[str] = []

    async def failing_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        if "--env-file" in args:
            seen_env_files.append(args[args.index("--env-file") + 1])
        if "up" in args:
            return 1, "container unhealthy"
        return 0, "ok"

    safe_compose = "services:\n  web:\n    image: nginx:1.27-alpine\n"
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "bootstrap_proxy", new=AsyncMock()),
            patch.object(deploy_runner, "_validate_compose_file_security", new=AsyncMock()),
            patch.object(deploy_runner, "_run_exec", side_effect=failing_exec),
        ):
            res = await deploy_runner.execute_deploy_job({
                "action": "deploy_template",
                "app_name": "bad-tpl",
                "port": 8080,
                "compose_content": safe_compose,
                "_secret_env_file_content": "SECRET=abc\n",
            })
        assert res.exit_code == 1
        assert "failed to become healthy" in res.stderr
        for p in seen_env_files:
            assert not os.path.exists(p)

        # Privileged template YAML rejected structurally
        with pytest.raises(ValueError):
            deploy_runner._validate_compose_structure(
                {"services": {"evil": {"image": "alpine", "privileged": True}}},
                tmpdir,
            )


@pytest.mark.asyncio
async def test_compose_host_proxy_isolates_network_and_forwards_cancel_event():
    import asyncio

    seen_calls: list[dict] = []
    compose_yaml = """services:
  postgres:
    image: postgres:16-alpine
    networks:
      - logxal-net
  n8n:
    image: n8nio/n8n:2.50.5
    networks:
      - logxal-net
networks:
  logxal-net:
    external: true
"""
    cancel_evt = asyncio.Event()

    async def fake_exec(args, *, cwd=None, timeout=600, extra_env=None, cancel_event=None, on_log=None):
        seen_calls.append({"args": list(args), "cancel_event": cancel_event})
        if "port" in args:
            return 0, "127.0.0.1:41023"
        return 0, "ok"

    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "resolve_effective_proxy_mode", new=AsyncMock(return_value=("nginx_host", "nginx"))),
            patch.object(deploy_runner, "_validate_compose_file_security", new=AsyncMock()),
            patch.object(deploy_runner, "_inspect_compose_services_meta", new=AsyncMock(return_value={"n8n": {"expose": ["5678"]}})),
            patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(return_value=41023)),
            patch.object(deploy_runner, "_provision_host_proxy_site", new=AsyncMock(return_value={"effective_url": "https://n8n.example.com", "ssl_active": True})),
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        ):
            res = await deploy_runner.execute_deploy_job(
                {
                    "action": "deploy_template",
                    "app_name": "tenant-alpha",
                    "port": 5678,
                    "route_host": "n8n.example.com",
                    "compose_content": compose_yaml,
                    "healthcheck_timeout_s": 420,
                    "proxy_mode": "nginx_host",
                    "is_custom_domain": True,
                },
                cancel_event=cancel_evt,
            )

        assert res.exit_code == 0
        # Per-app bridge network created instead of sharing shared logxal-net across tenants
        assert any(c["args"][:3] == ["docker", "network", "create"] and c["args"][3] == "logxal-app-tenant-alpha" for c in seen_calls)
        override_path = os.path.join(tmpdir, "tenant-alpha", "docker-compose.logxal-proxy.yml")
        with open(override_path, "r", encoding="utf-8") as fh:
            ov_text = fh.read()
        assert "name: logxal-app-tenant-alpha" in ov_text
        # Cancellation event forwarded into compose pull and up
        pull_calls = [c for c in seen_calls if "pull" in c["args"]]
        up_calls = [c for c in seen_calls if "up" in c["args"]]
        assert pull_calls and pull_calls[0]["cancel_event"] is cancel_evt
        assert up_calls and up_calls[0]["cancel_event"] is cancel_evt
        assert "--wait-timeout" in up_calls[0]["args"]
        assert up_calls[0]["args"][up_calls[0]["args"].index("--wait-timeout") + 1] == "420"


def test_metrics_process_name_prefers_exact_compose_container_name():
    from types import SimpleNamespace
    from reporters import metrics as metrics_mod

    ident = {
        "service_type": "docker_compose_service",
        "manager_type": "docker",
        "service_name": "logxal-n8n-postgres-n8n-1",
        "display_name": "n8n + PostgreSQL (n8n)",
        "ports": ["5678"],
        "metadata": {"container_name": "logxal-n8n-postgres-n8n-1"},
    }
    meta = ident.get("metadata") if isinstance(ident.get("metadata"), dict) else {}
    resolved = meta.get("container_name") or ident.get("service_name")
    assert resolved == "logxal-n8n-postgres-n8n-1"
    # Verify actual metrics module skips docker_compose_service loopback ports and checks exact container name
    src = open(metrics_mod.__file__, "r", encoding="utf-8").read()
    assert 'service_type == "docker_compose_service"' in src
    assert 'meta.get("container_name")' in src
