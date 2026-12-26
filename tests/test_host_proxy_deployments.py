"""Regression tests for first-class Host Nginx (nginx_host), Host Caddy (caddy_host), and safety guards."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from unittest.mock import AsyncMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from executor import deploy_runner, runner, whitelist


@pytest.mark.asyncio
async def test_bootstrap_proxy_skips_nginx_caddy_and_other_busy():
    for owner in ("nginx_host", "caddy_host", "other_busy"):
        with (
            patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value=owner)),
            patch.object(deploy_runner, "_run_exec", new=AsyncMock()) as mock_exec,
        ):
            res = await deploy_runner.bootstrap_proxy()
        assert res["detected_proxy"] == owner
        assert res["bootstrapped"] is False
        mock_exec.assert_not_awaited()


@pytest.mark.asyncio
async def test_nginx_host_blue_green_cutover_binds_loopback_and_preserves_old_slot_on_nginx_fail():
    calls: list[list[str]] = []

    async def fake_ok(args, **_kwargs):
        calls.append(list(args))
        cmd_str = " ".join(args)
        if "op_ls.sh" in cmd_str and "fullchain.pem" in cmd_str:
            return 0, "fullchain.pem"
        return 0, "ok"

    with (
        patch.object(deploy_runner, "APPS_ROOT", "/opt/logxal-apps"),
        patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
        patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(return_value=45123)),
        patch.object(deploy_runner, "_probe_container_health", new=AsyncMock(return_value=(True, "HTTP 200"))),
        patch.object(deploy_runner, "_ensure_acme_webroot", return_value="/opt/logxal-proxy/acme"),
        patch.object(deploy_runner, "_check_nginx_domain_conflict"),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_ok),
    ):
        res = await deploy_runner.execute_deploy_job({
            "action": "rollback_cached_image",
            "app_name": "client-site",
            "image_tag": "logxal/client-site:v2",
            "port": 3000,
            "active_slot": "blue",
            "route_host": "client.example.com",
            "tls_email": "ops@example.com",
            "proxy_mode": "nginx",
        })

    assert res.success is True
    out = json.loads(res.stdout)
    assert out["active_slot"] == "green"
    assert out["proxy_mode"] == "nginx_host"
    assert out["upstream_port"] == 45123
    assert out["ssl_active"] is True
    run_cmd = next(c for c in calls if c[:2] == ["docker", "run"])
    assert "127.0.0.1:45123:3000" in run_cmd
    # Nginx test + reload happen BEFORE old blue container is stopped
    test_idx = next(i for i, c in enumerate(calls) if "op_nginx_test.sh" in " ".join(c))
    stop_idx = next(i for i, c in enumerate(calls) if c[:3] == ["docker", "stop", "-t"] and "logxal-client-site-blue" in c)
    assert test_idx < stop_idx

    # Failure in nginx -t MUST tear down green candidate only and keep blue untouched
    fail_calls: list[list[str]] = []

    async def fake_fail_nginx(args, **_kwargs):
        fail_calls.append(list(args))
        if "op_nginx_test.sh" in " ".join(args):
            return 1, "syntax error"
        return 0, "ok"

    with (
        patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
        patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(return_value=45124)),
        patch.object(deploy_runner, "_probe_container_health", new=AsyncMock(return_value=(True, "HTTP 200"))),
        patch.object(deploy_runner, "_ensure_acme_webroot", return_value="/opt/logxal-proxy/acme"),
        patch.object(deploy_runner, "_check_nginx_domain_conflict"),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_fail_nginx),
    ):
        fail_res = await deploy_runner.execute_deploy_job({
            "action": "rollback_cached_image",
            "app_name": "client-site",
            "image_tag": "logxal/client-site:v2",
            "port": 3000,
            "active_slot": "blue",
            "route_host": "client.example.com",
            "tls_email": "ops@example.com",
        })

    assert fail_res.success is False
    stopped_or_removed = [c for c in fail_calls if c[:2] in (["docker", "stop"], ["docker", "rm"])]
    assert all("logxal-client-site-blue" not in c for c in stopped_or_removed)
    assert any("logxal-client-site-green" in c for c in stopped_or_removed)


@pytest.mark.asyncio
async def test_nginx_host_sslip_preview_falls_back_to_http_when_certbot_fails():
    async def fake_exec(args, **_kwargs):
        cmd_str = " ".join(args)
        if "op_ls.sh" in cmd_str:
            return 1, "not found"
        if "op_install_certbot.sh" in cmd_str:
            return 0, "ok"
        if "op_ssltls.sh" in cmd_str:
            return 1, "too many certificates already issued for sslip.io"
        return 0, "ok"

    with (
        patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
        patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(return_value=45129)),
        patch.object(deploy_runner, "_probe_container_health", new=AsyncMock(return_value=(True, "HTTP 200"))),
        patch.object(deploy_runner, "_ensure_acme_webroot", return_value="/opt/logxal-proxy/acme"),
        patch.object(deploy_runner, "_check_nginx_domain_conflict"),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
    ):
        res = await deploy_runner.execute_deploy_job({
            "action": "rollback_cached_image",
            "app_name": "demo-app",
            "image_tag": "logxal/demo-app:v1",
            "port": 3000,
            "active_slot": "blue",
            "route_host": "demo-app-203-0-113-5.sslip.io",
            "tls_email": "ops@example.com",
        })

    assert res.success is True
    out = json.loads(res.stdout)
    assert out["ssl_active"] is False
    assert out["effective_url"] == "http://demo-app-203-0-113-5.sslip.io"
    assert "HTTP active" in out["ssl_warning"]


@pytest.mark.asyncio
async def test_caddy_host_update_route_discovers_live_port_without_recreating_container():
    calls: list[list[str]] = []

    async def fake_exec(args, **_kwargs):
        calls.append(list(args))
        if args[:2] == ["docker", "port"]:
            return 0, "127.0.0.1:45200\n"
        return 0, "ok"

    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="caddy_host")),
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        ):
            res = await deploy_runner.execute_deploy_job({
                "action": "update_route",
                "app_name": "caddy-app",
                "image_tag": "logxal/caddy-app:v1",
                "port": 3000,
                "active_slot": "blue",
                "route_host": "app.example.com",
                "tls_email": "ops@example.com",
                "proxy_mode": "caddy",
            })

    assert res.success is True
    out = json.loads(res.stdout)
    assert out["route_updated"] is True
    assert out["proxy_mode"] == "caddy_host"
    assert not any(c[:2] == ["docker", "run"] for c in calls)
    assert any("op_caddy_reload.sh" in " ".join(c) for c in calls)


@pytest.mark.asyncio
async def test_marketplace_multi_upstream_dify_under_nginx_host():
    written_nginx: list[str] = []

    async def fake_write_priv(target_path: str, content: str):
        if target_path.endswith(".conf"):
            written_nginx.append(content)

    async def fake_exec(args, **_kwargs):
        if len(args) >= 4 and args[:2] == ["docker", "compose"] and "port" in args:
            if "dify-api" in args:
                return 0, "127.0.0.1:45301"
            if "dify-web" in args:
                return 0, "127.0.0.1:45302"
        if "op_ls.sh" in " ".join(args):
            return 0, "fullchain.pem"
        return 0, "ok"

    dify_compose = """services:
  dify-api:
    image: langgenius/dify-api:0.15.3
  dify-web:
    image: langgenius/dify-web:0.15.3
networks:
  logxal-net:
    external: true
"""
    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
            patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(side_effect=[45301, 45302])),
            patch.object(deploy_runner, "_validate_compose_file_security", new=AsyncMock()),
            patch.object(deploy_runner, "_ensure_acme_webroot", return_value="/opt/logxal-proxy/acme"),
            patch.object(deploy_runner, "_check_nginx_domain_conflict"),
            patch.object(deploy_runner, "_write_privileged_proxy_file", side_effect=fake_write_priv),
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        ):
            res = await deploy_runner.execute_deploy_job({
                "action": "deploy_template",
                "app_name": "dify-demo",
                "port": 3000,
                "route_host": "dify.example.com",
                "tls_email": "ops@example.com",
                "proxy_mode": "nginx",
                "compose_content": dify_compose,
                "ingress_routes": [
                    {"service": "dify-api", "port": 5001, "paths": ["/console/api", "/api", "/v1", "/files"]},
                    {"service": "dify-web", "port": 3000, "paths": ["/"]},
                ],
            })

        assert res.success is True
        out = json.loads(res.stdout)
        assert out["proxy_mode"] == "nginx_host"
        assert out["upstream_ports"] == {"dify-api": 45301, "dify-web": 45302}
        ov_path = os.path.join(tmpdir, "dify-demo", "docker-compose.logxal-proxy.yml")
        assert os.path.isfile(ov_path)
        ov_text = open(ov_path, "r").read()
        assert "127.0.0.1:45301:5001" in ov_text
        assert "127.0.0.1:45302:3000" in ov_text

    assert len(written_nginx) >= 1
    conf_latest = written_nginx[-1]
    assert "location ^~ /console/api" in conf_latest
    assert "http://127.0.0.1:45301" in conf_latest
    assert "http://127.0.0.1:45302" in conf_latest


def test_whitelist_and_runner_support_confd_certbot_caddy_test_and_var_lib_tmp():
    assert "/etc/nginx/conf.d/" in runner.ALLOWED_WRITE_DIRECTORIES
    for cmd in (
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_install_certbot.sh",
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_caddy_test.sh",
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_cp.sh -f /var/lib/logxal/tmp/logxal_px_abc /etc/nginx/conf.d/logxal-app.conf",
    ):
        ok, reason = whitelist.is_command_whitelisted(cmd, [])
        assert ok is True, reason

    bad_ok, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_cp.sh -f /var/lib/logxal/tmp/x /etc/passwd",
        [],
    )
    assert bad_ok is False
