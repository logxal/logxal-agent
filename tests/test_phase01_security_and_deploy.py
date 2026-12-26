"""Regression tests for Phase 01 (21 findings): agent sandboxing, deploy blockers, and secret-fetch ordering."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
SUDOERS_OPS = AGENT_DIR / "sudoers-ops"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from collectors import service_detector  # noqa: E402
from executor import deploy_runner, poller, runner, safe_log_reader, whitelist  # noqa: E402
from utils import diag_inspectors  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ── AG-01, AG-02, AG-03, AG-50: op_docker_deploy.sh + _validate_compose.py ───


@pytest.mark.parametrize(
    "argv",
    [
        ["volume", "create", "evil"],
        ["volume", "ls", "-d", "local", "-o", "type=none"],
        ["volume", "ls", "--opt=o=bind"],
        ["container", "exec", "web", "id"],
        ["container", "run", "alpine", "id"],
        ["builder", "create", "evil"],
        ["image", "save", "alpine"],
        ["buildx", "create", "evil"],
        ["buildx", "build", "--ssh", "default", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--iidfile=/tmp/id", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--metadata-file", "/tmp/meta", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--cache-to=type=local,dest=/tmp", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--cache-from=type=local,src=/etc", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--build-context", "host=/etc", "/opt/logxal-apps/demo"],
        ["inspect", "web-1"],
        ["inspect", "-f", "{{json .Config.Env}}", "web-1"],
        ["inspect", "-f", "{{.}}", "web-1"],
        ["container", "inspect", "web-1"],
        ["--allow-managed-proxy", "compose", "-f", "/opt/logxal-apps/demo/docker-compose.yml", "up", "-d"],
    ],
)
def test_ag01_ag02_ag50_op_docker_deploy_blocks_nested_and_flag_exploits(tmp_path, argv):
    wrapper = SUDOERS_OPS / "op_docker_deploy.sh"
    stub_docker = tmp_path / "docker"
    stub_docker.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    stub_docker.chmod(0o755)

    env = os.environ.copy()
    env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)

    proc = subprocess.run(
        ["bash", str(wrapper), *argv],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0, f"Unexpectedly allowed {argv}: stdout={proc.stdout} stderr={proc.stderr}"


def test_ag02_op_docker_deploy_allows_buildx_build_under_pwd_slash(tmp_path):
    managed_root = os.path.realpath(str(tmp_path / "managed"))
    app_dir = Path(managed_root) / "demo"
    app_dir.mkdir(parents=True)
    (app_dir / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")

    stub_docker = tmp_path / "docker"
    stub_docker.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
    stub_docker.chmod(0o755)

    env = os.environ.copy()
    env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)
    env["LOGXAL_TEST_MANAGED_ROOT"] = managed_root

    proc = subprocess.run(
        [
            "bash",
            str(SUDOERS_OPS / "op_docker_deploy.sh"),
            "buildx",
            "build",
            "--load",
            "--label",
            "logxal.app=demo",
            "-t",
            "logxal/demo:v1",
            str(app_dir),
        ],
        cwd="/",
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Failed under PWD=/: stdout={proc.stdout} stderr={proc.stderr}"


def test_ag03_validate_compose_managed_proxy_allowlist_and_tamper_rejection(tmp_path):
    vc = _load_module("_validate_compose_ag03", SUDOERS_OPS / "_validate_compose.py")
    managed_root = os.path.realpath(str(tmp_path / "opt"))
    proxy_dir = Path(managed_root) / "logxal-proxy"
    (proxy_dir / "caddy_data").mkdir(parents=True)
    (proxy_dir / "caddy_config").mkdir(parents=True)
    proxy_compose = proxy_dir / "docker-compose.yml"

    proxy_compose.write_text(deploy_runner.render_proxy_compose_yaml(), encoding="utf-8")
    resolved = vc.validate_compose_file(
        str(proxy_compose),
        project_dir=str(proxy_dir),
        allow_managed_proxy=True,
        managed_roots=(managed_root,),
    )
    assert resolved == os.path.realpath(str(proxy_compose))

    # Must reject managed proxy compose if allow_managed_proxy is False (normal app mode)
    with pytest.raises(vc.ComposeValidationError):
        vc.validate_compose_file(
            str(proxy_compose),
            project_dir=str(proxy_dir),
            allow_managed_proxy=False,
            managed_roots=(managed_root,),
        )

    # Reject tampered proxy stack: docker.sock mounted on caddy or unknown service under services:
    import yaml

    orig_yaml = proxy_compose.read_text(encoding="utf-8")
    tampered = proxy_dir / "docker-compose.yml"
    parsed_tampered = yaml.safe_load(orig_yaml)
    parsed_tampered["services"]["evil"] = {"image": "alpine:3.20"}
    tampered.write_text(yaml.safe_dump(parsed_tampered), encoding="utf-8")
    with pytest.raises(vc.ComposeValidationError, match="extra services"):
        vc.validate_compose_file(
            str(tampered),
            project_dir=str(proxy_dir),
            allow_managed_proxy=True,
            managed_roots=(managed_root,),
        )

    parsed_sock = yaml.safe_load(orig_yaml)
    parsed_sock["services"]["logxal-caddy"]["volumes"].append("/var/run/docker.sock:/var/run/docker.sock:ro")
    tampered.write_text(yaml.safe_dump(parsed_sock), encoding="utf-8")
    with pytest.raises(vc.ComposeValidationError, match="docker.sock"):
        vc.validate_compose_file(
            str(tampered),
            project_dir=str(proxy_dir),
            allow_managed_proxy=True,
            managed_roots=(managed_root,),
        )


def test_ag06_validate_compose_blocks_extends_control_nets_and_build_escapes(tmp_path):
    vc = _load_module("_validate_compose_ag06", SUDOERS_OPS / "_validate_compose.py")
    root = tmp_path / "logxal-apps"
    app_dir = root / "app1"
    app_dir.mkdir(parents=True)
    compose = app_dir / "docker-compose.yml"

    vectors = [
        ("services:\n  web:\n    extends:\n      service: base\n", "extends"),
        ("services:\n  web:\n    image: nginx:alpine\n    networks:\n      - logxal-proxy-ctrl\n", "proxy-ctrl"),
        ("services:\n  web:\n    image: nginx:alpine\nnetworks:\n  ctrl:\n    external: true\n    name: socket-proxy\n", "socket-proxy"),
        ("services:\n  web:\n    build:\n      context: .\n      entitlements: [network.host]\n", "entitlements"),
        ("services:\n  web:\n    build:\n      context: .\n      cache_to: [type=local,dest=/tmp]\n", "cache_to"),
        ("services:\n  web:\n    build:\n      context: .\n      cache_from: [type=local,src=/etc]\n", "cache_from"),
        ("services:\n  web:\n    build:\n      context: .\n      secrets: [host_sec]\n", "secrets"),
    ]
    for yaml_body, match_str in vectors:
        compose.write_text(yaml_body, encoding="utf-8")
        with pytest.raises(vc.ComposeValidationError) as exc:
            vc.validate_compose_file(str(compose), managed_roots=(str(root),))
        assert match_str in str(exc.value).lower(), f"Expected {match_str} in {exc.value}"


# ── AG-05, AG-17, AG-25, AG-27, AG-50: Whitelist, runner, safe_log_reader ────


def test_ag05_anchored_wrappers_and_canonical_bins_block_spoofing():
    # Spoofed relative or /tmp wrapper paths must fail both whitelist and runner detection
    spoofs = [
        "sudo /tmp/sudoers-ops/op_df.sh",
        "sudo /opt/logxal-apps/app/sudoers-ops/op_ls.sh /opt/logxal-apps/app",
        "sudo sudoers-ops/op_df.sh",
        "sudo /opt/logxal/logxal-agent/sudoers-ops/../bin/op_df.sh",
    ]
    for cmd in spoofs:
        ok, _ = whitelist.is_command_whitelisted(cmd, [])
        assert ok is False, f"Unexpectedly whitelisted spoof: {cmd}"
        assert runner._is_sudoers_wrapper_invocation(cmd.split()) is False

    # Symlinked /tmp binary spoofing basename check must fail
    for bin_spoof in (
        "sudo /tmp/systemctl restart nginx",
        "/tmp/docker restart web",
        "/tmp/tail -n 20 /var/log/syslog",
        "/tmp/python3 -m executor.backup --op dump-pg --target db --output-file /tmp/logxal-1.dump",
    ):
        ok, _ = whitelist.is_command_whitelisted(bin_spoof, [])
        assert ok is False, f"Unexpectedly whitelisted spoof binary: {bin_spoof}"


def test_ag25_sqlite_wal_shm_and_spool_denied_everywhere():
    sensitive_paths = [
        "/var/log/logxal/spool.db",
        "/var/log/logxal/spool.db-wal",
        "/var/log/logxal/spool.db-shm",
        "/var/log/logxal/spool.db.corrupt",
        "/opt/logxal-apps/myapp/data.db-wal",
        "/opt/logxal-apps/myapp/data.sqlite-shm",
        "/opt/logxal-apps/myapp/data.sqlite3-journal",
    ]
    for p in sensitive_paths:
        assert safe_log_reader.is_sensitive_log_path_denied(p) is True
        assert diag_inspectors._SENSITIVE_FILENAME_RE.search(os.path.basename(p)) is not None


def test_ag19_ag27_runner_maps_install_docker_ufw_caddy_and_docker_ps():
    wrapper_dir = runner._resolve_sudoers_wrapper_dir()
    assert runner.map_to_sudoers_wrapper(["sudo", "/opt/logxal/logxal-agent/install-docker.sh"]) == [
        "sudo",
        os.path.join(wrapper_dir, "op_install_docker.sh"),
    ]
    assert runner.map_to_sudoers_wrapper(["sudo", "ufw", "default", "allow", "outgoing"]) == [
        "sudo",
        os.path.join(wrapper_dir, "op_ufw.sh"),
        "default-allow-outgoing",
    ]
    assert runner.map_to_sudoers_wrapper(["sudo", "caddy", "reload", "--config", "/etc/caddy/Caddyfile"]) == [
        "sudo",
        os.path.join(wrapper_dir, "op_caddy_reload.sh"),
    ]

    with patch.object(runner.os, "geteuid", return_value=1000):
        assert runner.map_to_sudoers_wrapper(["docker", "ps", "-a"]) == [
            "sudo",
            "-n",
            os.path.join(wrapper_dir, "op_docker_readonly.sh"),
            "ps",
            "-a",
        ]
        assert runner.map_to_sudoers_wrapper(["docker", "ps", "--all"]) == [
            "sudo",
            "-n",
            os.path.join(wrapper_dir, "op_docker_readonly.sh"),
            "ps",
            "--all",
        ]

    # Service detector no longer emits wildcard du -sh /var/log/*
    cfg = service_detector.get_default_monitoring_config({})
    cmds = cfg["command_whitelist"]
    assert "du -sh /var/log" in cmds
    assert "du -sh /var/log/*" not in cmds


def test_ag19_install_and_update_strip_sync_self_restart():
    install_src = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    idx_start = install_src.index("install-docker.sh\" << 'EOF'")
    idx_end = install_src.index("\nEOF\n", idx_start)
    docker_heredoc = install_src[idx_start:idx_end]
    assert "systemctl restart logxal-agent" not in docker_heredoc

    update_src = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")
    assert "/var/lock" not in update_src
    assert "/run/logxal-locks" in update_src
    assert "LOCK_DIR}/success_" in update_src
    assert "systemctl restart logxal-agent" in update_src  # upgrade cleanup removes legacy restart


# ── AG-08, AG-20, AG-41, AG-50: Shell wrappers & _safe_fs ────────────────────


def test_ag08_op_ssltls_uses_run_logxal_locks():
    ssl_src = (SUDOERS_OPS / "op_ssltls.sh").read_text(encoding="utf-8")
    assert "/var/lock" not in ssl_src
    assert "/run/logxal-locks" in ssl_src


def test_ag20_op_uninstall_cleanup_nonblocking():
    uninst_src = (SUDOERS_OPS / "op_uninstall_cleanup.sh").read_text(encoding="utf-8")
    assert "--no-block" in uninst_src
    assert "disable logxal-agent.service" in uninst_src


def test_ag41_op_caddy_test_validates_sites_without_exec_skipping_cleanup():
    caddy_test_src = (SUDOERS_OPS / "op_caddy_test.sh").read_text(encoding="utf-8")
    assert "/etc/caddy/sites" in caddy_test_src
    assert "exec caddy validate --config \"$TMP_CADDYFILE\"" not in caddy_test_src
    assert "trap 'rm -f \"$TMP_CADDYFILE\"' EXIT" in caddy_test_src


def test_ag50_systemctl_is_active_accepts_templated_units_and_readonly_inspect():
    is_active = SUDOERS_OPS / "op_systemctl_is_active.sh"
    bad_over_64 = subprocess.run(
        ["bash", str(is_active), "a" * 65],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bad_over_64.returncode != 0

    # Mock systemctl nonexistent or check syntax validation directly
    ro = SUDOERS_OPS / "op_docker_readonly.sh"
    bad_unfmt = subprocess.run(["bash", str(ro), "inspect", "web-1"], capture_output=True, text=True, check=False)
    assert bad_unfmt.returncode != 0

    ok_id = subprocess.run(
        ["bash", str(ro), "inspect", "-f", "{{.Id}}", "nonexistent_c_1"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert "invalid arguments for op_docker_readonly inspect" not in ok_id.stderr


def test_ag29_safe_fs_chowns_app_writes_for_logxal(tmp_path, monkeypatch):
    safe_fs = _load_module("_safe_fs_ag29", SUDOERS_OPS / "_safe_fs.py")
    app_root = tmp_path / "opt" / "logxal-apps"
    app_sub = app_root / "demo"
    app_sub.mkdir(parents=True)
    real_root = os.path.realpath(str(app_root))
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    src_file = src_dir / "app.env"
    src_file.write_text("PORT=3000\n", encoding="utf-8")
    dst_file = app_sub / "sub" / ".env"

    chown_calls: list[tuple[int, int]] = []
    monkeypatch.setattr(safe_fs, "MANAGED_ROOTS", (real_root,))
    monkeypatch.setattr(safe_fs, "STAGED_TMP_ROOTS", (os.path.realpath(str(src_dir)),))
    monkeypatch.setattr(safe_fs, "_open_root_fd", lambda r, create_root=False: os.open(r, os.O_RDONLY | os.O_DIRECTORY))
    monkeypatch.setattr(safe_fs.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        safe_fs,
        "_app_owner_ids",
        lambda dst_root: (1234, 1234) if dst_root == real_root else None,
    )
    monkeypatch.setattr(safe_fs.os, "fchown", lambda fd, uid, gid: chown_calls.append((uid, gid)))
    monkeypatch.setattr(safe_fs.os, "chown", lambda p, uid, gid, **kw: chown_calls.append((uid, gid)))

    rc = safe_fs.op_cp([str(src_file), str(dst_file)])
    assert rc == 0
    assert (1234, 1234) in chown_calls


# ── AG-28: Git ASKPASS preserved into systemd-run & op_scoped_exec ───────────


@pytest.mark.asyncio
async def test_ag28_execute_command_passes_git_askpass_into_systemd_run(monkeypatch):
    recorded_cmds: list[list[str]] = []

    monkeypatch.setattr("utils.runtime_policy.is_remote_actions_disabled", lambda: (False, ""))
    monkeypatch.setattr(runner, "can_use_systemd_run", lambda: True)
    monkeypatch.setattr(runner, "_SYSTEMD_RUN_PATH", "/usr/bin/systemd-run")
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)

    def _fake_bounded(argv, *, timeout, env, on_timeout=None):
        recorded_cmds.append(list(argv))
        assert any(tok.startswith("--setenv=GIT_ASKPASS=") for tok in argv)
        assert any(tok == "--setenv=GIT_TERMINAL_PROMPT=0" for tok in argv)
        return 0, "ok", ""

    monkeypatch.setattr(runner, "_run_bounded_subprocess", _fake_bounded)

    res = await asyncio.to_thread(
        runner.execute_command,
        "git -C /opt/logxal-apps/myapp pull origin main",
        30,
        {"git_token": "ghp_phase01_secret_token"},
    )
    assert res.success is True
    assert len(recorded_cmds) == 1
    assert "ghp_phase01_secret_token" not in " ".join(recorded_cmds[0])


# ── AG-04, AG-07, AG-21, AG-49, AG-50: deploy_runner fixes ───────────────────


@pytest.mark.asyncio
async def test_ag04_ag07_ag21_compose_cutover_env_atomic_and_port_args(tmp_path, monkeypatch):
    app_root = tmp_path / "opt" / "logxal-apps" / "cmpapp"
    app_root.mkdir(parents=True)
    compose_path = app_root / "docker-compose.yml"
    compose_path.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

    port_calls: list[dict] = []
    seen_env_files: list[str] = []

    async def _fake_run_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        if "--env-file" in args:
            seen_env_files.append(args[args.index("--env-file") + 1])
        return 0, ""

    async def _fake_port(proj, svc, cport, **kwargs):
        port_calls.append({"proj": proj, "svc": svc, "cport": cport, **kwargs})
        return 24001

    monkeypatch.setattr(deploy_runner, "resolve_effective_proxy_mode", AsyncMock(return_value=("nginx_host", "nginx_host")))
    monkeypatch.setattr(deploy_runner, "_inspect_compose_services_meta", AsyncMock(return_value={"web": {"image": "nginx:alpine"}}))
    monkeypatch.setattr(deploy_runner, "_allocate_free_loopback_port", AsyncMock(return_value=24001))
    monkeypatch.setattr(deploy_runner, "_run_exec", _fake_run_exec)
    monkeypatch.setattr(deploy_runner, "_inspect_compose_service_host_port", _fake_port)
    monkeypatch.setattr(
        deploy_runner,
        "_provision_host_proxy_site",
        AsyncMock(return_value={"proxy_mode": "nginx_host", "ssl_active": False, "effective_url": "https://app.example.com"}),
    )

    override_target = app_root / "docker-compose.logxal-proxy.yml"
    sentinel_file = tmp_path / "outside.txt"
    sentinel_file.write_text("KEEP", encoding="utf-8")
    override_target.symlink_to(sentinel_file)

    # Atomic write rejects symlinked override_path (AG-07)
    with pytest.raises(OSError):
        await deploy_runner._compose_host_proxy_cutover(
            app_name="cmpapp",
            app_root=str(app_root),
            compose_path=str(compose_path),
            project_name="cmpapp",
            port=80,
            route_host="app.example.com",
            generated_route_host=None,
            tls_email="ops@example.com",
            proxy_mode="nginx_host",
            ingress_routes=None,
            compose_service="web",
            env_file_content="PORT=80\n",
            pull_first=False,
            wait_healthy=False,
            healthcheck_timeout_s=30,
            is_custom_domain=True,
        )
    assert sentinel_file.read_text(encoding="utf-8") == "KEEP"
    override_target.unlink()

    await deploy_runner._compose_host_proxy_cutover(
        app_name="cmpapp",
        app_root=str(app_root),
        compose_path=str(compose_path),
        project_name="cmpapp",
        port=80,
        route_host="app.example.com",
        generated_route_host=None,
        tls_email="ops@example.com",
        proxy_mode="nginx_host",
        ingress_routes=None,
        compose_service="web",
        env_file_content="PORT=80\n",
        pull_first=False,
        wait_healthy=False,
        healthcheck_timeout_s=30,
        is_custom_domain=True,
    )
    # AG-04: temp env file prefix has no leading dot
    assert seen_env_files and not os.path.basename(seen_env_files[0]).startswith(".")
    assert os.path.basename(seen_env_files[0]).startswith("logxal_cmp_")
    # AG-21: _inspect_compose_service_host_port receives app_root + compose_path + override_path
    assert port_calls and port_calls[0]["app_root"] == str(app_root)
    assert port_calls[0]["compose_path"] == str(compose_path)
    assert port_calls[0]["override_path"] == str(override_target)


@pytest.mark.asyncio
async def test_ag49_ag50_build_args_and_runtime_logs_inspect_format(tmp_path, monkeypatch):
    app_root = tmp_path / "opt" / "logxal-apps" / "bapp"
    app_root.mkdir(parents=True)
    (app_root / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")

    cmds: list[list[str]] = []

    async def _fake_exec(args, *, cwd=None, timeout=600, extra_env=None, on_log=None):
        cmds.append(list(args))
        return 0, "ok"

    monkeypatch.setattr(deploy_runner, "APPS_ROOT", str(tmp_path / "opt" / "logxal-apps"))
    monkeypatch.setattr(deploy_runner, "_run_exec", _fake_exec)

    await deploy_runner._build_image(
        app_name="bapp",
        app_root=str(app_root),
        image_tag="logxal/bapp:v1",
        stack_type="dockerfile",
        memory_limit="1024m",
        cpu_limit=2.0,
        node_options=None,
        env_file_content=None,
    )
    joined = " ".join(cmds[0])
    assert "--build-arg GOMAXPROCS=2" in joined
    assert "--build-arg CARGO_BUILD_JOBS=2" in joined
    assert "--build-arg MAKEFLAGS=-j2" in joined

    cmds.clear()
    await deploy_runner.execute_deploy_job({"action": "runtime_logs", "app_name": "bapp"})
    inspect_calls = [c for c in cmds if c[:2] == ["docker", "inspect"]]
    assert inspect_calls and all("-f" in c and "{{.Id}}" in c for c in inspect_calls)


# ── AG-20, AG-40: poller secret fetch gating & uninstall shutdown ────────────


@pytest.mark.asyncio
async def test_ag40_poller_rejects_locally_before_consuming_one_time_secrets():
    called_urls: list[str] = []

    async def _fake_post(url, **kwargs):
        called_urls.append(url)
        resp = MagicMock(status_code=200)
        if url == "/agent/command/claim":
            resp.json.return_value = {"status": "claimed", "lease_token": None}
        elif url.endswith("/secrets"):
            raise AssertionError("Secret endpoint must NOT be called before local validation!")
        return resp

    client = AsyncMock()
    client.post.side_effect = _fake_post
    config = SimpleNamespace(command_whitelist=[], watched_log_paths=[], monitored_log_files=[])

    # 1. Invalid write_file path
    await poller.process_command(
        client,
        config,
        {
            "command_id": "cmd-wf-bad",
            "command_text": json.dumps({"type": "write_file", "path": "/etc/passwd", "secret_ref": True}),
            "approval_token": "tok",
        },
    )
    # 2. Invalid deploy_job app_name
    await poller.process_command(
        client,
        config,
        {
            "command_id": "cmd-dj-bad",
            "command_text": json.dumps({"type": "deploy_job", "action": "build_and_cutover", "app_name": "../etc", "secret_ref": True}),
            "approval_token": "tok",
        },
    )
    # 3. Unwhitelisted JSON command
    await poller.process_command(
        client,
        config,
        {
            "command_id": "cmd-sh-bad",
            "command_text": json.dumps({"type": "command", "command": "rm -rf /", "secret_ref": True}),
            "approval_token": "tok",
        },
    )
    assert not any(u.endswith("/secrets") for u in called_urls)


@pytest.mark.asyncio
async def test_ag20_poller_uninstall_sets_revoked_and_shutdown_events(monkeypatch):
    revoked_event = asyncio.Event()
    shutdown_event = asyncio.Event()
    client = AsyncMock()
    claim_resp = MagicMock(status_code=200)
    claim_resp.json.return_value = {"status": "claimed", "lease_token": None}
    client.post.return_value = claim_resp

    monkeypatch.setattr(poller, "_write_and_spawn_uninstall_wrapper", lambda: True)
    await poller.process_command(
        client,
        SimpleNamespace(command_whitelist=[]),
        {"command_id": "cmd-uninst", "command_text": "logxal-uninstall", "approval_token": "tok"},
        shutdown_event=shutdown_event,
        revoked_event=revoked_event,
    )
    assert revoked_event.is_set() is True
    assert shutdown_event.is_set() is True
