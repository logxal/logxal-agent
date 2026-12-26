"""Batch 4 regression tests for Engine v2 deploy_runner, streaming stderr separation, and telemetry."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collectors import system as col_sys
from executor import deploy_runner, runner


def test_validate_tls_email_node_options_and_healthcheck_path():
    assert deploy_runner.validate_tls_email("admin@example.com") == "admin@example.com"
    assert deploy_runner.validate_tls_email("") is None
    with pytest.raises(ValueError):
        deploy_runner.validate_tls_email("bad\nemail@example.com")
    with pytest.raises(ValueError):
        deploy_runner.validate_tls_email("-rf@example.com")

    assert deploy_runner.validate_node_options("--max-old-space-size=1024") == "--max-old-space-size=1024"
    with pytest.raises(ValueError):
        deploy_runner.validate_node_options("--max-old-space-size=1024; rm -rf /")

    assert deploy_runner.validate_healthcheck_path("/healthz?ok=1") == "/healthz?ok=1"
    assert deploy_runner.validate_healthcheck_path("relative/path") == "/relative/path"
    with pytest.raises(ValueError):
        deploy_runner.validate_healthcheck_path("/health\ninjection")
    with pytest.raises(ValueError):
        deploy_runner.validate_healthcheck_path("/health;rm")


def test_extract_public_build_env_args_excludes_secrets():
    env_content = "\n".join([
        "NEXT_PUBLIC_API_URL=https://api.example.com",
        "VITE_APP_NAME='Logxal UI'",
        "PUBLIC_URL=https://cdn.example.com",
        "REACT_APP_STAGE=prod",
        "NUXT_PUBLIC_BASE=/app",
        "DATABASE_URL=postgres://user:secret@db/prod",
        "STRIPE_SECRET_KEY=sk_live_secret",
        "BAD;KEY=123",
    ])
    args = dict(deploy_runner._extract_public_build_env_args(env_content))
    assert args == {
        "NEXT_PUBLIC_API_URL": "https://api.example.com",
        "VITE_APP_NAME": "Logxal UI",
        "PUBLIC_URL": "https://cdn.example.com",
        "REACT_APP_STAGE": "prod",
        "NUXT_PUBLIC_BASE": "/app",
    }


@pytest.mark.asyncio
async def test_validate_compose_file_security_blocks_escape_vectors():
    with tempfile.TemporaryDirectory() as tmpdir:
        compose_path = os.path.join(tmpdir, "docker-compose.yml")
        with open(compose_path, "w") as fh:
            fh.write("services:\n  web:\n    image: nginx:alpine\n")

        # Privileged container must fail
        deploy_runner._validate_compose_structure(
            {"services": {"web": {"image": "nginx", "privileged": True}}},
            tmpdir,
        ) if False else None
        for bad_cfg in [
            {"services": {"web": {"image": "nginx", "privileged": True}}},
            {"services": {"web": {"image": "nginx", "network_mode": "host"}}},
            {"services": {"web": {"image": "nginx", "volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}}},
            {"services": {"web": {"image": "nginx", "volumes": ["../../etc:/host_etc"]}}},
            {"services": {"web": {"image": "nginx", "cap_add": ["SYS_ADMIN"]}}},
        ]:
            with pytest.raises(ValueError):
                deploy_runner._validate_compose_structure(bad_cfg, tmpdir)

        # Safe relative bind + safe image passes structural validator
        deploy_runner._validate_compose_structure(
            {"services": {"web": {"image": "nginx:alpine", "volumes": ["./data:/data"]}}},
            tmpdir,
        )


@pytest.mark.asyncio
async def test_build_image_railpack_uses_buildkit_without_memory_flag():
    calls: list[tuple[list[str], dict | None]] = []

    async def fake_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        calls.append((list(args), dict(extra_env or {})))
        return 0, "ok"

    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
            patch("executor.deploy_runner.shutil.which", return_value="/usr/local/bin/railpack"),
        ):
            mode = await deploy_runner._build_image(
                app_name="demo-app",
                app_root=tmpdir,
                image_tag="logxal-demo:v1",
                stack_type="railpack",
                memory_limit="1024m",
                cpu_limit=1.0,
                node_options=None,
                env_file_content="NEXT_PUBLIC_FOO=bar\nSECRET_KEY=supersecret\n",
            )

    assert mode == "railpack"
    buildx_calls = [c for c in calls if "buildx" in c[0] and "build" in c[0]]
    assert len(buildx_calls) == 1
    cmd_args, env_map = buildx_calls[0]
    assert "--memory" not in cmd_args
    assert "DOCKER_BUILDKIT" in env_map and env_map["DOCKER_BUILDKIT"] == "1"
    # Verify build-arg includes public var only and never exposes SECRET_KEY on CLI
    joined = " ".join(cmd_args)
    assert "NEXT_PUBLIC_FOO=bar" in joined
    assert "supersecret" not in joined
    assert f"BUILDKIT_SYNTAX={deploy_runner.RAILPACK_FRONTEND_SYNTAX}" in joined
    assert any(a.startswith("id=env") for a in cmd_args)


@pytest.mark.asyncio
async def test_run_exec_survives_log_pause_without_losing_lines_and_stops_cleanly():
    logs: list[str] = []

    async def on_log(line: str):
        logs.append(line)

    rc, tail = await deploy_runner._run_exec(
        [sys.executable, "-c", "import time, sys; print('first'); sys.stdout.flush(); time.sleep(0.7); print('second')"],
        timeout=10,
        on_log=on_log,
    )
    assert rc == 0
    assert any("first" in ln for ln in logs)
    assert any("second" in ln for ln in logs)
    assert "second" in tail


@pytest.mark.asyncio
async def test_execute_deploy_job_stop_app_and_destroy_app():
    calls: list[list[str]] = []

    async def fake_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        calls.append(list(args))
        if args[:3] == ["docker", "image", "ls"]:
            return 0, "logxal/myapp:v1\n"
        return 0, "ok"

    with tempfile.TemporaryDirectory() as tmpdir:
        with (
            patch.object(deploy_runner, "APPS_ROOT", tmpdir),
            patch.object(deploy_runner, "_run_exec", side_effect=fake_exec),
        ):
            app_dir = os.path.join(tmpdir, "myapp")
            os.makedirs(app_dir, exist_ok=True)
            with open(os.path.join(app_dir, "docker-compose.yml"), "w") as fh:
                fh.write("services:\n  web:\n    image: nginx:alpine\n")
            stop_res = await deploy_runner.execute_deploy_job({"action": "stop_app", "app_name": "myapp"})
            assert stop_res.exit_code == 0
            assert any("stop" in c for c in calls)
            assert any("down" in c for c in calls)

            calls.clear()
            destroy_res = await deploy_runner.execute_deploy_job({"action": "destroy_app", "app_name": "myapp"})
            assert destroy_res.exit_code == 0
            assert any("--rmi" in c and "--volumes" in c for c in calls)
            assert any(c[:2] == ["docker", "rmi"] and "logxal/myapp:v1" in c for c in calls)


@pytest.mark.asyncio
async def test_detect_host_port_80_443_owner_prefers_pidfiles_and_sudo_op_ports():
    async def fake_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        return 0, "nginx 1234 0.0.0.0:80\n"

    def fake_isfile(path: str) -> bool:
        return path.endswith("op_ports.sh")

    with (
        patch.object(deploy_runner.os.path, "isfile", side_effect=fake_isfile),
        patch.object(deploy_runner, "_run_exec", side_effect=fake_exec) as mock_exec,
    ):
        owner = await deploy_runner.detect_host_port_80_443_owner()
    assert owner == "nginx_host"
    mock_exec.assert_awaited_once()
    assert "op_ports.sh" in " ".join(mock_exec.call_args.args[0])


@pytest.mark.asyncio
async def test_runner_execute_command_streaming_merge_stderr_false_separates_tail():
    chunks: list[tuple[str, int]] = []

    async def on_chunk(chunk: str, seq: int):
        chunks.append((chunk, seq))

    with patch.object(runner, "map_to_sudoers_wrapper", side_effect=lambda cmd: cmd):
        res = await runner.execute_command_streaming(
            f'{sys.executable} -c "import sys; print(\'OUT_LINE\'); sys.stderr.write(\'ERR_LINE\\n\')"',
            timeout_seconds=10,
            on_chunk=on_chunk,
            merge_stderr=False,
        )
    assert res.exit_code == 0
    assert "OUT_LINE" in res.stdout
    assert "ERR_LINE" in res.stderr
    joined_chunks = "".join(c for c, _ in chunks)
    assert "ERR_LINE" not in joined_chunks


@pytest.mark.asyncio
async def test_runner_execute_command_streaming_kills_process_on_cancel():
    cancel_ev = asyncio.Event()

    async def trigger_cancel():
        await asyncio.sleep(0.15)
        cancel_ev.set()

    with patch.object(runner, "map_to_sudoers_wrapper", side_effect=lambda cmd: cmd):
        canceler = asyncio.create_task(trigger_cancel())
        res = await runner.execute_command_streaming(
            f'{sys.executable} -c "import time; time.sleep(30)"',
            timeout_seconds=30,
            cancel_event=cancel_ev,
        )
        await canceler
    assert res.success is False
    assert res.exit_code != 0
    assert "cancel" in (res.error or "").lower()

    # Verify asyncio.CancelledError also cleans up child process without hanging
    with patch.object(runner, "map_to_sudoers_wrapper", side_effect=lambda cmd: cmd):
        task = asyncio.create_task(
            runner.execute_command_streaming(
                f'{sys.executable} -c "import time; time.sleep(30)"',
                timeout_seconds=30,
            )
        )
        await asyncio.sleep(0.15)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task


def test_is_containerized_pid_detects_cgroup_paths():
    fake_cgroup = "0::/system.slice/docker-abc123def456.scope\n"
    m = MagicMock()
    m.__enter__.return_value.read.return_value = fake_cgroup
    with patch("builtins.open", return_value=m):
        assert col_sys._is_containerized_pid(99999) is True

    fake_host_cgroup = "0::/system.slice/nginx.service\n"
    m2 = MagicMock()
    m2.__enter__.return_value.read.return_value = fake_host_cgroup
    with patch("builtins.open", return_value=m2):
        assert col_sys._is_containerized_pid(99999) is False
