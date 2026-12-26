"""Phase P0 regression tests for agent deployment hardening, compose security, and runtime safety."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import deploy_runner, runner  # noqa: E402
from utils import ws_client  # noqa: E402


def _load_safe_fs():
    spec = importlib.util.spec_from_file_location(
        "agent_safe_fs",
        str(AGENT_DIR / "sudoers-ops" / "_safe_fs.py"),
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_is_build_command_does_not_block_lifecycle_or_route_actions():
    for action in ("stop_app", "destroy_app", "update_route", "bootstrap_proxy", "rollback_cached_image"):
        cmd = {"command_text": json.dumps({"type": "deploy_job", "action": action, "app_name": "demo"})}
        assert ws_client._is_build_command(cmd) is False, f"{action} should bypass build semaphore"

    for build_action in ("build_and_cutover", "deploy_template"):
        cmd = {"command_text": json.dumps({"type": "deploy_job", "action": build_action, "app_name": "demo"})}
        assert ws_client._is_build_command(cmd) is True


@pytest.mark.asyncio
async def test_terminate_proc_tolerates_permission_and_missing_process():
    proc = MagicMock()
    proc.returncode = None
    proc.terminate.side_effect = PermissionError("root child")
    await deploy_runner._safe_terminate_proc(proc)
    proc.terminate.assert_called_once()

    async def fake_wait():
        return 0

    proc2 = MagicMock()
    proc2.returncode = None
    proc2.terminate.side_effect = None
    proc2.wait = fake_wait

    async def timeout_wait_for(coro, timeout=5.0):
        coro.close()
        raise asyncio.TimeoutError()

    proc2.kill.side_effect = ProcessLookupError("exited")
    with patch("asyncio.wait_for", side_effect=timeout_wait_for):
        await deploy_runner._safe_terminate_proc(proc2)
    proc2.kill.assert_called_once()


@pytest.mark.asyncio
async def test_compose_security_blocks_advanced_escape_vectors_and_untrusted_labels():
    with tempfile.TemporaryDirectory() as tmpdir:
        app_root = os.path.realpath(tmpdir)
        compose_path = os.path.join(app_root, "docker-compose.yml")

        bad_payloads = [
            "secrets:\n  db_pass:\n    file: /etc/shadow\nservices:\n  web:\n    image: nginx:alpine\n",
            "configs:\n  host_cfg:\n    file: /etc/hosts\nservices:\n  web:\n    image: nginx:alpine\n",
            "services:\n  web:\n    image: nginx:alpine\n    env_file:\n      - /etc/logxal/secrets.env\n",
            "services:\n  web:\n    image: nginx:alpine\n    userns_mode: host\n",
            "services:\n  web:\n    image: nginx:alpine\n    cap_add:\n      - CAP_SYS_ADMIN\n",
            "services:\n  web:\n    image: nginx:alpine\n    build:\n      context: .\n      additional_contexts:\n        etc: /etc\n",
            "services:\n  web:\n    image: nginx:alpine\n    networks:\n      - logxal-proxy-ctrl\nnetworks:\n  logxal-proxy-ctrl:\n    external: true\n",
        ]
        for idx, body in enumerate(bad_payloads):
            with open(compose_path, "w", encoding="utf-8") as fh:
                fh.write(body)
            with pytest.raises(ValueError, match=r".+"):
                await deploy_runner._validate_compose_file_security(compose_path, app_root)

        # Untrusted user repo cannot inject caddy.* labels when allow_caddy_labels=False
        with open(compose_path, "w", encoding="utf-8") as fh:
            fh.write(
                "services:\n  web:\n    image: nginx:alpine\n    labels:\n      caddy: evil.com\n      caddy.reverse_proxy: '{{upstreams 80}}'\n"
            )
        with pytest.raises(ValueError, match="Caddy proxy labels"):
            await deploy_runner._validate_compose_file_security(
                compose_path,
                app_root,
                allow_caddy_labels=False,
            )

        # Trusted marketplace template IS allowed to carry caddy.* labels
        await deploy_runner._validate_compose_file_security(
            compose_path,
            app_root,
            allow_caddy_labels=True,
        )

        # Relative symlink inside app_root pointing to a separate dir outside app_root is blocked with "escapes"
        with tempfile.TemporaryDirectory() as outside_dir:
            outside_link = os.path.join(app_root, "escape_sibling")
            os.symlink(outside_dir, outside_link)
            with open(compose_path, "w", encoding="utf-8") as fh:
                fh.write(
                    "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - ./escape_sibling:/data\n"
                )
            with pytest.raises(ValueError, match="escapes"):
                await deploy_runner._validate_compose_file_security(compose_path, app_root)

        # Relative symlink inside app_root pointing to /etc is blocked (Forbidden host path on Linux, escapes on macOS /private/etc)
        evil_link = os.path.join(app_root, "escape_dir")
        os.symlink("/etc", evil_link)
        with open(compose_path, "w", encoding="utf-8") as fh:
            fh.write(
                "services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - ./escape_dir:/data\n"
            )
        with pytest.raises(ValueError, match=r"Forbidden host path|escapes"):
            await deploy_runner._validate_compose_file_security(compose_path, app_root)


@pytest.mark.asyncio
async def test_compose_security_fails_closed_without_yaml_or_docker_ast():
    with tempfile.TemporaryDirectory() as tmpdir:
        compose_path = os.path.join(tmpdir, "docker-compose.yml")
        with open(compose_path, "w", encoding="utf-8") as fh:
            fh.write("services:\n  web:\n    image: nginx:alpine\n")

        import builtins

        real_import = builtins.__import__

        def block_yaml(name, *args, **kwargs):
            if name == "yaml":
                raise ImportError("no yaml")
            return real_import(name, *args, **kwargs)

        with (
            patch.object(builtins, "__import__", side_effect=block_yaml),
            patch.object(deploy_runner.shutil, "which", return_value=None),
        ):
            with pytest.raises(ValueError, match="unable to parse YAML/Compose AST"):
                await deploy_runner._validate_compose_file_security(compose_path, tmpdir)


def test_safe_fs_allows_relative_symlink_within_parent_and_blocks_escape(monkeypatch):
    safe_fs = _load_safe_fs()
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(os.path.realpath(tmpdir))
        monkeypatch.setattr(safe_fs, "MANAGED_ROOTS", (str(root),))
        avail = root / "sites-available"
        enabled = root / "sites-enabled"
        avail.mkdir()
        enabled.mkdir()
        (avail / "app.conf").write_text("server {}", encoding="utf-8")
        # Classic nginx relative symlink: ../sites-available/app.conf
        (enabled / "app.conf").symlink_to("../sites-available/app.conf")

        fd = os.open(str(root), os.O_RDONLY)
        try:
            safe_fs._rmtree_dir_fd(fd, "sites-enabled", str(root))
        finally:
            os.close(fd)
        assert not enabled.exists()
        assert (avail / "app.conf").exists()

        # Symlink escaping outside root must be rejected
        bad_dir = root / "escape-test"
        bad_dir.mkdir()
        (bad_dir / "leak").symlink_to("../../etc/passwd")
        fd2 = os.open(str(root), os.O_RDONLY)
        try:
            with pytest.raises(safe_fs.SafeFsError, match="outside allowed"):
                safe_fs._rmtree_dir_fd(fd2, "escape-test", str(root))
        finally:
            os.close(fd2)


@pytest.mark.asyncio
async def test_run_exec_incremental_utf8_tail_cap_and_cancellation():
    # Multibyte UTF-8 split at byte boundaries must decode cleanly without replacement chars
    py_script = (
        "import sys, time\n"
        "data = ('🚀' * 20).encode('utf-8')\n"
        "for i in range(0, len(data), 1):\n"
        "    sys.stdout.buffer.write(data[i:i+1])\n"
        "    sys.stdout.buffer.flush()\n"
    )
    streamed: list[str] = []

    async def on_log(chunk: str) -> None:
        streamed.append(chunk)

    rc, out = await deploy_runner._run_exec([sys.executable, "-c", py_script], on_log=on_log, timeout=15)
    assert rc == 0
    assert "\ufffd" not in out
    assert "🚀" * 20 in "".join(streamed)

    # Tail cap stays bounded well below giant stdout output
    huge_script = "print('x' * 200000)"
    rc2, out2 = await deploy_runner._run_exec([sys.executable, "-c", huge_script], timeout=15)
    assert rc2 == 0
    assert len(out2.encode("utf-8")) <= deploy_runner._DEPLOY_OUTPUT_TAIL_CAP_BYTES + 4096

    # cancel_event stops long-running subprocess promptly
    cancel_ev = asyncio.Event()

    async def trigger_cancel() -> None:
        await asyncio.sleep(0.15)
        cancel_ev.set()

    canceller = asyncio.create_task(trigger_cancel())
    rc3, out3 = await deploy_runner._run_exec(
        [sys.executable, "-c", "import time; print('started', flush=True); time.sleep(10)"],
        timeout=15,
        cancel_event=cancel_ev,
    )
    await canceller
    assert rc3 == -1
    assert "cancelled" in out3.lower()


@pytest.mark.asyncio
async def test_blue_green_cutover_isolates_non_caddy_docker_app_network():
    calls: list[list[str]] = []

    async def fake_exec(args, **_kwargs):
        calls.append(list(args))
        return 0, "ok"

    with (
        patch.object(deploy_runner, "APPS_ROOT", "/opt/logxal-apps"),
        patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
        patch.object(deploy_runner, "_allocate_free_loopback_port", new=AsyncMock(return_value=24567)),
        patch.object(deploy_runner, "_probe_container_health", new=AsyncMock(return_value=(True, "HTTP 200"))),
        patch.object(deploy_runner, "_provision_host_proxy_site", new=AsyncMock(return_value={"proxy_mode": "nginx_host", "ssl_active": True, "effective_url": "https://app.example.com"})),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
    ):
        res = await deploy_runner._blue_green_cutover(
            app_name="tenant-app",
            image_tag="logxal-tenant-app:v1",
            port=3000,
            active_slot="blue",
            route_host="app.example.com",
            tls_email="ops@example.com",
            env_file_content=None,
            memory_limit="512m",
            cpu_limit=0.5,
            healthcheck_path="/",
            healthcheck_timeout_s=30,
            proxy_mode="nginx_host",
        )

    assert res["active_slot"] == "green"
    flat = [" ".join(c) for c in calls]
    assert any("docker network create logxal-app-tenant-app" in line for line in flat)
    assert any("--network logxal-app-tenant-app" in line for line in flat)
    assert not any("--network logxal-net" in line for line in flat)


@pytest.mark.asyncio
async def test_update_route_recreates_compose_when_compose_content_changes():
    with tempfile.TemporaryDirectory() as tmpdir:
        app_root = os.path.join(os.path.realpath(tmpdir), "n8n-app")
        os.makedirs(app_root, exist_ok=True)
        compose_path = os.path.join(app_root, "docker-compose.yml")
        with open(compose_path, "w", encoding="utf-8") as fh:
            fh.write("services:\n  n8n:\n    image: n8nio/n8n:1.80.0\n    environment:\n      N8N_PROTOCOL: http\n")

        new_compose = "services:\n  n8n:\n    image: n8nio/n8n:1.80.0\n    environment:\n      N8N_PROTOCOL: https\n"

        with (
            patch.object(deploy_runner, "APPS_ROOT", os.path.realpath(tmpdir)),
            patch.object(deploy_runner, "detect_host_port_80_443_owner", new=AsyncMock(return_value="nginx_host")),
            patch.object(deploy_runner, "_find_running_compose_host_routes", new=AsyncMock(return_value=[{"port": 25001, "paths": ["/"]}])),
            patch.object(deploy_runner, "_compose_host_proxy_cutover", new=AsyncMock(return_value={"proxy_mode": "nginx_host", "ssl_active": True, "effective_url": "https://n8n.example.com"})) as mock_cutover,
        ):
            raw = await deploy_runner.execute_deploy_job(
                {
                    "type": "deploy_job",
                    "action": "update_route",
                    "app_name": "n8n-app",
                    "app_root": app_root,
                    "port": 5678,
                    "route_host": "n8n.example.com",
                    "proxy_mode": "nginx_host",
                    "is_custom_domain": True,
                    "is_template": True,
                    "compose_content": new_compose,
                }
            )

        assert raw.exit_code == 0
        res = json.loads(raw.stdout)
        assert res["route_updated"] is True
        mock_cutover.assert_awaited_once()
        with open(compose_path, "r", encoding="utf-8") as fh:
            assert "N8N_PROTOCOL: https" in fh.read()


@pytest.mark.asyncio
async def test_inspect_container_loopback_port_returns_none_on_oserror():
    with patch.object(
        deploy_runner,
        "_run_exec",
        new=AsyncMock(side_effect=PermissionError("docker socket blocked")),
    ):
        port = await deploy_runner._inspect_container_loopback_port("logxal-demo-blue", 3000)
    assert port is None
