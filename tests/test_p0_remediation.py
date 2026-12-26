"""Regression tests for Phase 1 P0-1..P0-4 remediation items."""

from __future__ import annotations

import asyncio
import errno
import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import tarfile
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import deploy_runner, runner  # noqa: E402
from utils import ws_client  # noqa: E402


def _load_validate_compose():
    spec = importlib.util.spec_from_file_location(
        "agent_validate_compose_p0",
        str(AGENT_DIR / "sudoers-ops" / "_validate_compose.py"),
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# P0-1: op_docker_deploy.sh + _validate_compose.py snapshot confinement
# ---------------------------------------------------------------------------


def test_p0_1_validate_compose_snapshot_mode_and_rejections(tmp_path):
    vc = _load_validate_compose()
    managed_root = os.path.realpath(str(tmp_path / "managed"))
    app_dir = os.path.join(managed_root, "demo-app")
    os.makedirs(os.path.join(app_dir, "data"), exist_ok=True)
    extra_yml = os.path.join(app_dir, "extra.yml")
    with open(extra_yml, "w", encoding="utf-8") as fh:
        fh.write("services:\n  worker:\n    image: alpine:3.20\n")

    snap_dir = os.path.realpath(str(tmp_path / "logxal-compose-snap-abc123"))
    os.makedirs(snap_dir, mode=0o700, exist_ok=True)
    os.chmod(snap_dir, 0o700)
    snap_compose = os.path.join(snap_dir, "compose_0.yml")
    with open(snap_compose, "w", encoding="utf-8") as fh:
        fh.write(
            "services:\n"
            "  web:\n"
            "    image: nginx:alpine\n"
            "    volumes:\n"
            "      - ./data:/usr/share/nginx/html\n"
        )
    os.chmod(snap_compose, 0o600)

    # Happy path: snapshot compose with confined --project-dir + relative volume
    resolved = vc.validate_compose_file(
        snap_compose,
        project_dir=app_dir,
        snapshot_dir=snap_dir,
        managed_roots=(managed_root,),
    )
    assert resolved == os.path.realpath(snap_compose)

    # AG-06: Top-level include (even relative) is unconditionally forbidden in snapshot & normal mode
    snap_include_compose = os.path.join(snap_dir, "compose_inc.yml")
    with open(snap_include_compose, "w", encoding="utf-8") as fh:
        fh.write(
            "include:\n"
            "  - extra.yml\n"
            "services:\n"
            "  web:\n"
            "    image: nginx:alpine\n"
        )
    os.chmod(snap_include_compose, 0o600)
    with pytest.raises(vc.ComposeValidationError, match="include"):
        vc.validate_compose_file(
            snap_include_compose,
            project_dir=app_dir,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )

    # Missing --project-dir must be rejected in snapshot mode
    with pytest.raises(vc.ComposeValidationError, match="explicit confined --project-dir"):
        vc.validate_compose_file(
            snap_compose,
            project_dir=None,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )

    # Unconfined --project-dir outside managed_roots must be rejected
    outside_dir = os.path.realpath(str(tmp_path / "outside-app"))
    os.makedirs(outside_dir, exist_ok=True)
    with pytest.raises(vc.ComposeValidationError, match="outside managed deployment roots"):
        vc.validate_compose_file(
            snap_compose,
            project_dir=outside_dir,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )

    # Reference into snapshot_dir from volume or include must be rejected
    bad_snap_vol = os.path.join(snap_dir, "compose_bad_vol.yml")
    with open(bad_snap_vol, "w", encoding="utf-8") as fh:
        fh.write(
            f"services:\n  web:\n    image: nginx:alpine\n    volumes:\n      - {snap_dir}:/leak\n"
        )
    os.chmod(bad_snap_vol, 0o600)
    with pytest.raises(vc.ComposeValidationError):
        vc.validate_compose_file(
            bad_snap_vol,
            project_dir=app_dir,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )

    # Wrong permissions on snapshot file or symlinked compose snapshot must be rejected
    os.chmod(snap_compose, 0o644)
    with pytest.raises(vc.ComposeValidationError, match="0600"):
        vc.validate_compose_file(
            snap_compose,
            project_dir=app_dir,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )
    os.chmod(snap_compose, 0o600)

    sym_compose = os.path.join(snap_dir, "compose_sym.yml")
    os.symlink(snap_compose, sym_compose)
    with pytest.raises(vc.ComposeValidationError, match="non-symlink"):
        vc.validate_compose_file(
            sym_compose,
            project_dir=app_dir,
            snapshot_dir=snap_dir,
            managed_roots=(managed_root,),
        )


def test_p0_1_op_docker_deploy_e2e_snapshot_and_fallback_project_dir(tmp_path):
    managed_root = os.path.realpath(str(tmp_path / "managed"))
    app_dir = Path(managed_root) / "demo-app"
    app_dir.mkdir(parents=True)
    compose_file = app_dir / "docker-compose.yml"
    compose_file.write_text(
        "services:\n  web:\n    image: nginx:alpine\n",
        encoding="utf-8",
    )

    recorded_args_file = tmp_path / "docker_args.json"
    snap_seen_file = tmp_path / "snap_seen.txt"
    stub_docker = tmp_path / "docker"
    stub_docker.write_text(
        f"""#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
with open({str(recorded_args_file)!r}, "w", encoding="utf-8") as fh:
    json.dump(argv, fh)
for i, tok in enumerate(argv):
    if tok == "-f" and i + 1 < len(argv):
        with open({str(snap_seen_file)!r}, "w", encoding="utf-8") as sfh:
            sfh.write(argv[i + 1] + "\\n" + str(os.path.exists(argv[i + 1])))
sys.exit(0)
""",
        encoding="utf-8",
    )
    stub_docker.chmod(0o755)

    env = os.environ.copy()
    env["LOGXAL_TEST_MANAGED_ROOT"] = managed_root
    env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)
    env["TMPDIR"] = str(tmp_path)

    # Case 1: `-f <managed_compose>` WITHOUT `--project-directory` (must infer dirname(compose_file), NOT $PWD)
    proc = subprocess.run(
        [
            "bash",
            str(AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh"),
            "compose",
            "-f",
            str(compose_file),
            "up",
            "-d",
        ],
        cwd=str(tmp_path),  # Intentionally outside managed_root
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr} stdout={proc.stdout}"

    argv = json.loads(recorded_args_file.read_text(encoding="utf-8"))
    assert "--project-directory" in argv
    pdir_idx = argv.index("--project-directory")
    assert argv[pdir_idx + 1] == os.path.realpath(str(app_dir))

    snap_path, existed_during_exec = snap_seen_file.read_text(encoding="utf-8").splitlines()
    assert "logxal-compose-snap-" in snap_path
    assert existed_during_exec == "True"
    # Original compose file path must NOT be passed directly to docker
    assert str(compose_file) not in argv
    # Temporary snapshot directory must be cleaned up on exit
    assert not Path(snap_path).parent.exists()


# ---------------------------------------------------------------------------
# P0-2: update.sh transactional rollback on pip / smoke-check failure
# ---------------------------------------------------------------------------


def _build_signed_update_server(tmp_path: Path, version: str, payload_files: dict[str, str]):
    serve_dir = tmp_path / f"serve-{version}"
    serve_dir.mkdir(parents=True, exist_ok=True)
    src_root = tmp_path / f"pkg-{version}" / "logxal-agent-main"
    src_root.mkdir(parents=True, exist_ok=True)

    for rel, content in payload_files.items():
        target = src_root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_hex_path = tmp_path / f"release-{version}.key"
    pub_hex_path.write_text(pub_raw.hex() + "\n", encoding="utf-8")

    tar_path = serve_dir / f"logxal-agent-v{version}.tar.gz"
    with tarfile.open(tar_path, "w:gz") as tf:
        tf.add(src_root, arcname="logxal-agent-main")

    archive_bytes = tar_path.read_bytes()
    digest = hashlib.sha256(archive_bytes).hexdigest()
    (serve_dir / f"logxal-agent-v{version}.tar.gz.sha256").write_text(
        f"{digest}  logxal-agent-v{version}.tar.gz\n",
        encoding="utf-8",
    )
    sig = priv.sign(archive_bytes)
    (serve_dir / f"logxal-agent-v{version}.tar.gz.sig").write_bytes(sig)

    # Also serve backend mirror paths /agent/download(.sha256|.sig)
    agent_dir = serve_dir / "agent"
    agent_dir.mkdir(exist_ok=True)
    (agent_dir / "download").write_bytes(archive_bytes)
    (agent_dir / "download.sha256").write_text(f"{digest}  agent.tar.gz\n", encoding="utf-8")
    (agent_dir / "download.sig").write_bytes(sig)

    class _QuietHandler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(serve_dir), **kwargs)

        def log_message(self, format, *args):
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, pub_hex_path


def _setup_live_install_dir(base: Path, *, pip_exit_code: int) -> tuple[Path, Path, Path, Path]:
    install_dir = base / "install"
    (install_dir / "venv" / "bin").mkdir(parents=True)
    (install_dir / "collectors").mkdir(parents=True)
    (install_dir / "reporters").mkdir(parents=True)
    (install_dir / "executor").mkdir(parents=True)
    (install_dir / "utils").mkdir(parents=True)
    (install_dir / "sudoers-ops").mkdir(parents=True)

    (install_dir / "VERSION.txt").write_text("1.0.0\n", encoding="utf-8")
    (install_dir / "agent.py").write_text("MARKER = 'OLD_AGENT'\n", encoding="utf-8")
    (install_dir / "config.py").write_text("CFG = 'OLD_CFG'\n", encoding="utf-8")
    (install_dir / "requirements.txt").write_text("# old req\n", encoding="utf-8")
    (install_dir / "collectors" / "marker.py").write_text("COL = 'OLD_COL'\n", encoding="utf-8")
    (install_dir / "executor" / "poller.py").write_text("X = 1\n", encoding="utf-8")
    (install_dir / "executor" / "runner.py").write_text("X = 1\n", encoding="utf-8")
    (install_dir / "utils" / "ws_client.py").write_text("X = 1\n", encoding="utf-8")

    py_wrapper = install_dir / "venv" / "bin" / "python"
    py_wrapper.write_text(f"#!/usr/bin/env bash\nexec {sys.executable!r} \"$@\"\n", encoding="utf-8")
    py_wrapper.chmod(0o755)

    pip_stub = install_dir / "venv" / "bin" / "pip"
    pip_stub.write_text(f"#!/usr/bin/env bash\nexit {pip_exit_code}\n", encoding="utf-8")
    pip_stub.chmod(0o755)

    config_file = base / "config.env"
    service_file = base / "logxal-agent.service"
    service_file.write_text("[Service]\nDescription=old\n", encoding="utf-8")
    log_dir = base / "log"
    log_dir.mkdir(exist_ok=True)
    return install_dir, config_file, service_file, log_dir


@pytest.mark.parametrize("failure_mode", ["pip_fail", "smoke_fail"])
def test_p0_2_update_sh_rolls_back_atomically_on_failure(tmp_path, failure_mode):
    install_dir, config_file, service_file, log_dir = _setup_live_install_dir(
        tmp_path,
        pip_exit_code=1 if failure_mode == "pip_fail" else 0,
    )
    broken_or_ok_agent = (
        "raise RuntimeError('broken staged agent')\n"
        if failure_mode == "smoke_fail"
        else "MARKER = 'NEW_AGENT'\n"
    )
    payload = {
        "VERSION.txt": "1.1.0\n",
        "agent.py": broken_or_ok_agent,
        "config.py": "CFG = 'NEW_CFG'\n",
        "requirements.txt": "# new req\n",
        "logxal-agent.service": "[Service]\nDescription=new\n",
        "collectors/marker.py": "COL = 'NEW_COL'\n",
        "collectors/new_only.py": "ONLY_NEW = True\n",
        "executor/poller.py": "X = 2\n",
        "executor/runner.py": "X = 2\n",
        "utils/ws_client.py": "X = 2\n",
        "reporters/__init__.py": "",
        "sudoers-ops/op_noop.sh": "#!/usr/bin/env bash\nexit 0\n",
    }

    server, port, pub_key_path = _build_signed_update_server(tmp_path, "1.1.0", payload)
    try:
        config_file.write_text(
            f"LOGXAL_API_URL=http://127.0.0.1:{port}\nLOGXAL_AGENT_VERSION=1.0.0\n",
            encoding="utf-8",
        )
        lock_tmp = tmp_path / "run_tmp"
        lock_tmp.mkdir()
        env = os.environ.copy()
        env.update(
            {
                "TMPDIR": str(lock_tmp),
                "LOGXAL_UPDATE_TEST_INSTALL_DIR": str(install_dir),
                "LOGXAL_UPDATE_TEST_CONFIG_FILE": str(config_file),
                "LOGXAL_UPDATE_TEST_PUBLIC_KEY_FILE": str(pub_key_path),
                "LOGXAL_UPDATE_TEST_SERVICE_FILE": str(service_file),
                "LOGXAL_UPDATE_TEST_LOG_DIR": str(log_dir),
            }
        )
        proc = subprocess.run(
            ["bash", str(AGENT_DIR / "update.sh"), "1.1.0"],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert proc.returncode != 0
        # Entire install tree & config must be rolled back to 1.0.0 state
        assert (install_dir / "VERSION.txt").read_text(encoding="utf-8").strip() == "1.0.0"
        assert "OLD_AGENT" in (install_dir / "agent.py").read_text(encoding="utf-8")
        assert "OLD_COL" in (install_dir / "collectors" / "marker.py").read_text(encoding="utf-8")
        assert not (install_dir / "collectors" / "new_only.py").exists()
        assert "LOGXAL_AGENT_VERSION=1.0.0" in config_file.read_text(encoding="utf-8")
        assert "Description=old" in service_file.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# P0-3: disconnect_revoked clean shutdown with exit code 78
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p0_3_handle_message_revoked_sets_shutdown_and_notify_stopping(monkeypatch):
    notify_calls = []
    monkeypatch.setattr(ws_client, "notify_stopping", lambda s="Agent Stopping": notify_calls.append(s) or True)

    ws = MagicMock()
    ws.close = AsyncMock()
    run_event = asyncio.Event()
    run_event.set()
    revoked_event = asyncio.Event()
    shutdown_event = asyncio.Event()

    await ws_client._handle_message(
        ws,
        {"type": "disconnect_revoked", "reason": "server_deleted"},
        client=object(),
        config=SimpleNamespace(),
        run_event=run_event,
        revoked_event=revoked_event,
        shutdown_event=shutdown_event,
    )

    assert revoked_event.is_set() is True
    assert shutdown_event.is_set() is True
    assert run_event.is_set() is False
    ws.close.assert_awaited_once()
    assert notify_calls and "server_deleted" in notify_calls[0]


@pytest.mark.asyncio
async def test_p0_3_agent_main_returns_exit_78_on_disconnect_revoked(monkeypatch):
    monkeypatch.setenv("LOGXAL_SERVER_ID", "srv-1")
    monkeypatch.setenv("LOGXAL_SERVER_TOKEN", "tok-1234567890123456")
    import agent as agent_module

    fake_cfg = SimpleNamespace(
        api_url="https://api.example.com",
        server_id="srv-1",
        server_name="srv-name",
        agent_version="1.0.0",
        server_token="tok-1234567890123456",
        heartbeat_interval=120,
        metrics_interval=60,
        monitored_processes=[],
        monitored_ports=[],
        monitored_log_files=[],
        command_whitelist=[],
        remote_actions_disabled=False,
    )
    fake_client = MagicMock()
    fake_client.aclose = AsyncMock()

    monkeypatch.setattr(agent_module, "config", fake_cfg)
    monkeypatch.setattr(agent_module, "setup_logging", lambda **_kw: None)
    monkeypatch.setattr(agent_module, "create_http_client", lambda _cfg: fake_client)
    monkeypatch.setattr(agent_module, "notify_ready", lambda *_a, **_k: True)
    monkeypatch.setattr(agent_module, "notify_stopping", lambda *_a, **_k: True)
    monkeypatch.setattr(agent_module.command_journal, "areconcile_interrupted_on_startup", AsyncMock(return_value=0))
    monkeypatch.setattr(agent_module, "send_hello", AsyncMock(return_value=True))

    monkeypatch.setattr(agent_module, "heartbeat_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "metrics_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "incident_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "log_monitor_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "security_runtime_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "service_rescan_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "memory_maintenance_loop", lambda *a, **kw: asyncio.sleep(30))
    monkeypatch.setattr(agent_module, "watchdog_loop", lambda: asyncio.sleep(30))

    async def _revoking_cmd_loop(_client, _cfg, run_event, shutdown_event=None, revoked_event=None):
        await asyncio.sleep(0.01)
        if revoked_event is not None:
            revoked_event.set()
        run_event.clear()
        if shutdown_event is not None:
            shutdown_event.set()

    monkeypatch.setattr(agent_module, "command_channel_loop", _revoking_cmd_loop)

    rc = await asyncio.wait_for(agent_module.main(), timeout=5.0)
    assert rc == 78
    fake_client.aclose.assert_awaited_once()

    service_text = (AGENT_DIR / "logxal-agent.service").read_text(encoding="utf-8")
    install_text = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    assert "RestartPreventExitStatus=78" in service_text
    assert "RestartPreventExitStatus=78" in install_text


# ---------------------------------------------------------------------------
# P0-4: atomic_write_text crash safety & permissions
# ---------------------------------------------------------------------------


def test_p0_4_atomic_write_text_preserves_existing_file_on_enospc(tmp_path, monkeypatch):
    work_dir = tmp_path / "atomic-write-check"
    work_dir.mkdir()
    target = work_dir / "important.conf"
    target.write_text("original=value\n", encoding="utf-8")

    real_fdopen = os.fdopen

    class _FailingFile:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc, tb):
            return self._inner.__exit__(exc_type, exc, tb)

        def write(self, data):
            # Simulate partial write followed by mid-write ENOSPC
            self._inner.write(data[:4])
            raise OSError(errno.ENOSPC, "No space left on device")

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(os, "fdopen", lambda *a, **kw: _FailingFile(real_fdopen(*a, **kw)))

    with pytest.raises(OSError) as exc_info:
        runner.atomic_write_text(str(target), "corrupted-new-content")
    assert exc_info.value.errno == errno.ENOSPC

    # Existing file stays untouched and no leftover temp files remain
    assert target.read_text(encoding="utf-8") == "original=value\n"
    leftovers = [p for p in work_dir.iterdir() if p.name != "important.conf"]
    assert leftovers == []


def test_p0_4_atomic_write_text_modes_and_symlink_rejection(tmp_path):
    env_file = tmp_path / ".env.production"
    runner.atomic_write_text(str(env_file), "SECRET=abc\n")
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600

    assert runner._default_write_mode("/etc/nginx/sites-enabled/demo.conf") == 0o644
    assert runner._default_write_mode("/etc/caddy/Caddyfile") == 0o644
    assert runner._default_write_mode("/opt/logxal-apps/demo/.env") == 0o600
    assert runner._default_write_mode("/opt/logxal-apps/demo/app.yml") == 0o640

    default_file = tmp_path / "app.yml"
    runner.atomic_write_text(str(default_file), "ok: true\n")
    assert stat.S_IMODE(default_file.stat().st_mode) == 0o640

    # Symlink target must be rejected with ELOOP
    real_dst = tmp_path / "real_dst.txt"
    real_dst.write_text("do-not-touch", encoding="utf-8")
    sym_dst = tmp_path / "sym_dst.txt"
    os.symlink(real_dst, sym_dst)
    with pytest.raises(OSError) as exc_info:
        runner.atomic_write_text(str(sym_dst), "hijacked")
    assert exc_info.value.errno == errno.ELOOP
    assert real_dst.read_text(encoding="utf-8") == "do-not-touch"

    # execute_write_file returns failure if atomic_write_text hits ENOSPC
    allowed_target = tmp_path / "managed.conf"
    allowed_target.write_text("keep-me", encoding="utf-8")
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(runner, "ALLOWED_WRITE_DIRECTORIES", (str(tmp_path) + "/",))
        mp.setattr(
            runner,
            "atomic_write_text",
            MagicMock(side_effect=OSError(errno.ENOSPC, "No space left on device")),
        )
        res = runner.execute_write_file(str(allowed_target), "overwrite-me")
    assert res["success"] is False
    assert allowed_target.read_text(encoding="utf-8") == "keep-me"


@pytest.mark.asyncio
async def test_p0_4_bootstrap_proxy_uses_atomic_write_and_preserves_on_error(tmp_path, monkeypatch):
    proxy_dir = tmp_path / "proxy"
    proxy_dir.mkdir()
    compose_path = proxy_dir / "docker-compose.yml"
    compose_path.write_text("existing-proxy: true\n", encoding="utf-8")

    run_exec_mock = AsyncMock(return_value=(0, ""))
    atomic_mock = MagicMock(side_effect=OSError(errno.ENOSPC, "disk full"))

    monkeypatch.setattr(deploy_runner, "PROXY_DIR", str(proxy_dir))
    monkeypatch.setattr(deploy_runner, "detect_host_port_80_443_owner", AsyncMock(return_value="none"))
    monkeypatch.setattr(deploy_runner, "_run_exec", run_exec_mock)
    monkeypatch.setattr(deploy_runner, "atomic_write_text", atomic_mock)

    with pytest.raises(OSError, match="disk full"):
        await deploy_runner.bootstrap_proxy()

    run_exec_mock.assert_awaited_once()
    atomic_mock.assert_called_once()
    assert compose_path.read_text(encoding="utf-8") == "existing-proxy: true\n"
