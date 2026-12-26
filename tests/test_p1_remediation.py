"""Regression tests for Phase 2 P1-1..P1-6 remediation items."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import deploy_runner, poller, runner  # noqa: E402
from executor.runner import CommandResult  # noqa: E402
from utils import spool as spool_mod  # noqa: E402
from utils import ws_client  # noqa: E402


# ---------------------------------------------------------------------------
# P1-1: Bounded _run_exec_split, deploy_job secret scrub, scoped unit stop
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_1_run_exec_split_caps_256k_and_scrubs_secrets(monkeypatch):
    monkeypatch.setattr(
        deploy_runner,
        "_wrap_for_cgroup_escape_async",
        AsyncMock(side_effect=lambda args, **_kw: args),
    )

    secret = "ghp_superSecretTokenValue1234567890"
    script = (
        "import sys; "
        f"sys.stdout.write(('A' * 350000) + 'TAIL_OUT token={secret}'); "
        f"sys.stderr.write(('B' * 350000) + 'TAIL_ERR Bearer {secret}')"
    )
    rc, out, err = await deploy_runner._run_exec_split([sys.executable, "-c", script], timeout=15)

    assert rc == 0
    assert len(out.encode("utf-8")) <= deploy_runner._SPLIT_STREAM_CAP_BYTES
    assert len(err.encode("utf-8")) <= deploy_runner._SPLIT_STREAM_CAP_BYTES
    assert "TAIL_OUT" in out
    assert "TAIL_ERR" in err
    assert secret not in out
    assert secret not in err
    assert "***REDACTED***" in out
    assert "***REDACTED***" in err


@pytest.mark.asyncio
async def test_p1_1_run_exec_stops_systemd_unit_on_cancel_and_timeout(monkeypatch, tmp_path):
    monkeypatch.setenv("LOGXAL_DEPLOY_SCOPED_OK", "1")
    monkeypatch.setattr(deploy_runner.os.path, "exists", lambda p: p == "/run/systemd/system")
    monkeypatch.setattr(
        deploy_runner,
        "_resolve_docker_deploy_prefix_async",
        AsyncMock(return_value=["sudo", "-n", str(AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh")]),
    )
    monkeypatch.setattr(
        deploy_runner,
        "_resolve_deploy_scoped_prefix_async",
        AsyncMock(return_value=["sudo", "-n", str(AGENT_DIR / "sudoers-ops" / "op_scoped_exec.sh")]),
    )

    wrapped = await deploy_runner._wrap_for_cgroup_escape_async(
        ["docker", "compose", "ps"],
        unit_name="logxal-job-abc123.scope",
    )
    assert "--unit=logxal-job-abc123.service" in wrapped

    stopped_units: list[str] = []

    async def _fake_stop(unit: str | None) -> None:
        if unit:
            stopped_units.append(unit)

    monkeypatch.setattr(deploy_runner, "_stop_deploy_job_unit", _fake_stop)

    # Simulate _run_exec with a fake long-sleeping subprocess + immediate timeout
    fake_proc = MagicMock()
    fake_proc.returncode = None
    fake_proc.terminate = MagicMock()
    fake_proc.kill = MagicMock()
    fake_proc.wait = AsyncMock(return_value=-15)
    fake_proc.stdout = MagicMock()
    fake_proc.stdout.read = AsyncMock(side_effect=lambda *_a: asyncio.sleep(0.05, result=b""))

    monkeypatch.setattr(
        deploy_runner.asyncio,
        "create_subprocess_exec",
        AsyncMock(return_value=fake_proc),
    )

    cancel_ev = asyncio.Event()
    cancel_ev.set()
    rc, out = await deploy_runner._run_exec(
        ["docker", "compose", "up", "-d"],
        timeout=10,
        cancel_event=cancel_ev,
    )
    assert rc == -1
    assert "cancelled" in out.lower()
    assert len(stopped_units) == 1
    assert stopped_units[0].startswith("logxal-job-")


@pytest.mark.asyncio
async def test_p1_1_execute_deploy_job_scrubs_unhandled_exception(monkeypatch):
    monkeypatch.setattr(
        deploy_runner,
        "validate_app_name",
        MagicMock(side_effect=RuntimeError("boom with https://ghp_secretToken987654321@github.com/org/repo")),
    )
    res = await deploy_runner.execute_deploy_job({"action": "build_and_cutover", "app_name": "demo"})
    assert res.success is False
    assert "ghp_secretToken987654321" not in res.stderr
    assert "***REDACTED" in res.stderr


def test_p1_1_op_docker_deploy_unit_validation(tmp_path):
    # Ensure invalid --unit fails with "Invalid --unit" (and no basename option error)
    # even when no `docker` binary exists in PATH or LOGXAL_TEST_DOCKER_BIN is missing.
    import shutil

    no_docker_dir = tmp_path / "no-docker-bin"
    no_docker_dir.mkdir()
    basename_bin = shutil.which("basename")
    if basename_bin:
        (no_docker_dir / "basename").symlink_to(basename_bin)
    no_docker_env = os.environ.copy()
    no_docker_env["PATH"] = str(no_docker_dir)
    no_docker_env["LOGXAL_TEST_DOCKER_BIN"] = str(tmp_path / "missing-docker")

    for bad_argv in (
        ["--unit=../evil", "--version"],
        ["docker", "--unit=../evil", "--version"],
    ):
        bad = subprocess.run(
            ["/bin/bash", str(AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh"), *bad_argv],
            env=no_docker_env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad.returncode != 0
        assert "Invalid --unit" in bad.stderr
        assert "basename:" not in bad.stderr

    stub_docker = tmp_path / "docker"
    stub_docker.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    stub_docker.chmod(0o755)
    env = os.environ.copy()
    env["LOGXAL_TEST_DOCKER_BIN"] = str(stub_docker)

    for good_argv in (
        ["--unit=logxal-job-deadbeef1234.scope", "--version"],
        ["docker", "--unit=logxal-job-deadbeef1234.scope", "--version"],
    ):
        ok = subprocess.run(
            ["bash", str(AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh"), *good_argv],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert ok.returncode == 0, ok.stderr
        assert "basename:" not in ok.stderr


# ---------------------------------------------------------------------------
# P1-2: Durable pending_command_results spool, cap=200, drain, unknown reconciliation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_p1_2_report_result_spools_transient_skips_4xx_and_drains(monkeypatch):
    cmd_res = CommandResult(
        exit_code=0,
        stdout="TOKEN=secret_abc_999\nok",
        stderr="",
        executed_at="2026-12-18T00:00:00Z",
        execution_duration_ms=12,
        success=True,
    )

    with patch("executor.poller.asyncio.sleep", new=AsyncMock()):
        # Permanent 422 must NOT spool
        c422 = MagicMock()
        c422.post = AsyncMock(return_value=SimpleNamespace(status_code=422))
        ok_perm = await poller.report_result(c422, "cmd-perm", "tok-perm", cmd_res)
        assert ok_perm is False
        assert await poller.command_journal.apending_result_count() == 0

        # Transient 503 must spool with scrubbed payload
        c503 = MagicMock()
        c503.post = AsyncMock(return_value=SimpleNamespace(status_code=503))
        ok_trans = await poller.report_result(c503, "cmd-trans-1", "tok-1", cmd_res, lease_token="l1")
        assert ok_trans is False
        assert await poller.command_journal.apending_result_count() == 1

    queued = await poller.command_journal.apop_pending_results()
    assert len(queued) == 1
    assert "secret_abc_999" not in queued[0]["payload"]["stdout"]
    assert "***REDACTED***" in queued[0]["payload"]["stdout"]

    # Add second transient failure and verify drain stops on 503 then clears on 200
    await poller.command_journal.aenqueue_pending_result(
        "cmd-trans-2",
        "tok-2",
        {"command_id": "cmd-trans-2", "exit_code": 1},
    )
    assert await poller.command_journal.apending_result_count() == 2

    drain_client = MagicMock()
    drain_client.post = AsyncMock(
        side_effect=[
            SimpleNamespace(status_code=200),
            SimpleNamespace(status_code=503),
        ]
    )
    drained = await poller.drain_pending_results(drain_client)
    assert drained == 1
    assert await poller.command_journal.apending_result_count() == 1

    # On permanent 404 during drain, the remaining poison pill is dropped
    drain_client2 = MagicMock()
    drain_client2.post = AsyncMock(return_value=SimpleNamespace(status_code=404))
    drained2 = await poller.drain_pending_results(drain_client2)
    assert drained2 == 0
    assert await poller.command_journal.apending_result_count() == 0


def test_p1_2_pending_result_queue_caps_at_200(tmp_path):
    journal = spool_mod.CommandExecutionJournal(db_path=str(tmp_path / "cap.db"))
    try:
        for i in range(215):
            ok = journal.enqueue_pending_result(
                f"cmd-{i}",
                f"tok-{i}",
                {"command_id": f"cmd-{i}", "idx": i},
            )
            assert ok is True
        assert journal.pending_result_count() == spool_mod.MAX_PENDING_RESULT_ROWS
        assert spool_mod.MAX_PENDING_RESULT_ROWS == 200
        remaining = journal.pop_pending_results(limit=250)
        assert len(remaining) == 200
        # Oldest 15 rows were evicted
        remaining_ids = {r["command_id"] for r in remaining}
        assert "cmd-0" not in remaining_ids
        assert "cmd-214" in remaining_ids
    finally:
        journal.close()


@pytest.mark.asyncio
async def test_p1_2_process_command_distinguishes_inflight_vs_unknown_orphan(tmp_path, monkeypatch):
    # Active in-flight command must NOT report premature failure on duplicate dispatch
    db_file = str(tmp_path / "reconcile.db")
    j1 = spool_mod.CommandExecutionJournal(db_path=db_file)
    monkeypatch.setattr(poller, "command_journal", j1)
    monkeypatch.setattr(spool_mod, "command_journal", j1)

    started, cached = await poller._journal_try_begin("cmd-live", "nonce-1")
    assert started is True and cached is None

    client = MagicMock()
    client.post = AsyncMock(
        return_value=SimpleNamespace(
            status_code=200,
            json=lambda: {"status": "claimed", "claim_nonce": "nonce-1"},
        )
    )
    cfg = SimpleNamespace(remote_actions_disabled=False, command_whitelist=["df -h"], watched_log_paths=[])
    run_event = asyncio.Event()
    run_event.set()

    # Duplicate arrival while cmd-live is actively running in j1 -> skips silently without posting error
    await poller.process_command(
        client,
        cfg,
        {"command_id": "cmd-live", "command_text": "df -h", "approval_token": "tok-live"},
        run_event=run_event,
    )
    result_calls_while_live = [c for c in client.post.await_args_list if c.args[0] == "/agent/command/result"]
    assert result_calls_while_live == []
    j1.close()

    # Simulated crash + fresh journal where 'cmd-live' is no longer active in memory -> reports interrupted unknown outcome
    j2 = spool_mod.CommandExecutionJournal(db_path=db_file)
    monkeypatch.setattr(poller, "command_journal", j2)
    monkeypatch.setattr(spool_mod, "command_journal", j2)
    try:
        client.post.reset_mock()
        await poller.process_command(
            client,
            cfg,
            {"command_id": "cmd-live", "command_text": "df -h", "approval_token": "tok-live"},
            run_event=run_event,
        )
        # Expect /agent/command/result called with exit_code=-1 & interrupted outcome
        result_calls = [c for c in client.post.await_args_list if c.args[0] == "/agent/command/result"]
        assert len(result_calls) == 1
        assert result_calls[0].kwargs["json"]["exit_code"] == -1
        assert "interrupted" in result_calls[0].kwargs["json"]["stderr"].lower()
    finally:
        j2.close()


# ---------------------------------------------------------------------------
# P1-3: op_backup_ops.sh SQLite WAL backup, crash-safe restore, tar-slip on volumes
# ---------------------------------------------------------------------------


def test_p1_3_op_backup_ops_sqlite_wal_backup_and_atomic_restore(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    target_root = tmp_path / "app"
    target_root.mkdir()
    db_file = target_root / "data.db"

    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT);")
    conn.execute("INSERT INTO items VALUES (1, 'before_backup');")
    conn.commit()
    db_file.chmod(0o640)

    dump_out = staging / "logxal-sqlite-dump.db"
    env = os.environ.copy()
    env["LOGXAL_BACKUP_STAGING_DIR"] = str(staging)
    env["LOGXAL_BACKUP_TEST_ROOT"] = str(target_root)

    try:
        dump_proc = subprocess.run(
            [
                "bash",
                str(AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh"),
                "dump-sqlite",
                "--target",
                str(db_file),
                "--output",
                str(dump_out),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert dump_proc.returncode == 0, dump_proc.stderr
        assert dump_out.is_file()

        check_conn = sqlite3.connect(str(dump_out))
        assert check_conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        rows = check_conn.execute("SELECT id, val FROM items;").fetchall()
        check_conn.close()
        assert rows == [(1, "before_backup")]

        # Mutate live DB & create stale sidecar WAL/SHM files, then restore
        conn.execute("INSERT INTO items VALUES (2, 'unwanted_after_backup');")
        conn.commit()
        conn.close()

        wal_file = Path(f"{db_file}-wal")
        shm_file = Path(f"{db_file}-shm")
        wal_file.write_bytes(b"stale-wal-bytes")
        shm_file.write_bytes(b"stale-shm-bytes")

        rest_proc = subprocess.run(
            [
                "bash",
                str(AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh"),
                "restore-sqlite",
                "--target",
                str(db_file),
                "--input",
                str(dump_out),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert rest_proc.returncode == 0, rest_proc.stderr
        assert not wal_file.exists()
        assert not shm_file.exists()

        restored_conn = sqlite3.connect(str(db_file))
        restored_rows = restored_conn.execute("SELECT id, val FROM items;").fetchall()
        restored_conn.close()
        assert restored_rows == [(1, "before_backup")]
    finally:
        try:
            conn.close()
        except Exception:
            pass


def test_p1_3_op_backup_ops_named_volume_blocks_tarslip_before_docker(tmp_path):
    staging = tmp_path / "staging"
    staging.mkdir()
    malicious_tar = staging / "logxal-tarslip.tar.gz"

    with tarfile.open(malicious_tar, "w:gz") as tf:
        info = tarfile.TarInfo("escape_link")
        info.type = tarfile.SYMTYPE
        info.linkname = "../../etc/passwd"
        tf.addfile(info)

    docker_invoked = tmp_path / "docker_invoked"
    stub_docker = tmp_path / "docker"
    stub_docker.write_text(
        f"#!/usr/bin/env bash\ntouch {str(docker_invoked)!r}\nexit 0\n",
        encoding="utf-8",
    )
    stub_docker.chmod(0o755)

    env = os.environ.copy()
    env["LOGXAL_BACKUP_STAGING_DIR"] = str(staging)
    env["LOGXAL_BACKUP_TEST_DOCKER_BIN"] = str(stub_docker)

    proc = subprocess.run(
        [
            "bash",
            str(AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh"),
            "restore-volume",
            "--target",
            "app_data_vol",
            "--input",
            str(malicious_tar),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "link escapes" in proc.stderr.lower() or "unsafe" in proc.stderr.lower()
    assert not docker_invoked.exists()

    script_text = (AGENT_DIR / "sudoers-ops" / "op_backup_ops.sh").read_text(encoding="utf-8")
    assert "postgres:17-alpine" in script_text
    assert "postgres:15-alpine" not in script_text
    assert "systemd-run" in script_text


# ---------------------------------------------------------------------------
# P1-4: op_swapfile.sh container check, df headroom, idempotent fstab
# ---------------------------------------------------------------------------


def _make_stub_bin(bin_dir: Path, name: str, script_body: str) -> None:
    p = bin_dir / name
    p.write_text("#!/usr/bin/env bash\n" + script_body, encoding="utf-8")
    p.chmod(0o755)


def test_p1_4_op_swapfile_guards_and_idempotent_fstab(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    swapfile = tmp_path / "swapfile"
    fstab = tmp_path / "fstab"
    swapon_flag = tmp_path / "swapon_active"

    # Common stubs (fallocate, mkswap, dd, rm, chmod)
    _make_stub_bin(bin_dir, "fallocate", f"touch {str(swapfile)!r}\n")
    _make_stub_bin(bin_dir, "mkswap", "exit 0\n")
    _make_stub_bin(
        bin_dir,
        "swapon",
        f'if [[ "${{1:-}}" == "--show" ]]; then\n  [[ -f {str(swapon_flag)!r} ]] && echo "{swapfile} file 1024M 0B -2"\n  exit 0\nfi\ntouch {str(swapon_flag)!r}\nexit 0\n',
    )

    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:/usr/bin:/bin"
    env["LOGXAL_TEST_SWAPFILE"] = str(swapfile)
    env["LOGXAL_TEST_FSTAB"] = str(fstab)

    # 1. Container virtualization lxc -> reject
    _make_stub_bin(bin_dir, "systemd-detect-virt", "echo lxc\nexit 0\n")
    _make_stub_bin(bin_dir, "df", "echo 'Filesystem 1M-blocks Used Available Capacity Mounted on'\necho '/dev/vda1 50000 5000 45000 10% /'\n")
    r_lxc = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_swapfile.sh"), "1G"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_lxc.returncode != 0
    assert "lxc" in r_lxc.stderr.lower()

    # 2. Insufficient disk space (< 1024 + 1536 = 2560M) -> reject
    _make_stub_bin(bin_dir, "systemd-detect-virt", "echo none\nexit 1\n")
    _make_stub_bin(bin_dir, "df", "echo 'Filesystem 1M-blocks Used Available Capacity Mounted on'\necho '/dev/vda1 10000 8000 2000 80% /'\n")
    r_disk = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_swapfile.sh"), "1G"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_disk.returncode != 0
    assert "insufficient free disk space" in r_disk.stderr.lower()

    # 3. Healthy run persists fstab once, second run is idempotent
    _make_stub_bin(bin_dir, "df", "echo 'Filesystem 1M-blocks Used Available Capacity Mounted on'\necho '/dev/vda1 50000 5000 45000 10% /'\n")
    r_ok1 = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_swapfile.sh"), "1G"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ok1.returncode == 0, r_ok1.stderr
    r_ok2 = subprocess.run(
        ["bash", str(AGENT_DIR / "sudoers-ops" / "op_swapfile.sh"), "1G"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_ok2.returncode == 0, r_ok2.stderr
    fstab_lines = [ln for ln in fstab.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert fstab_lines == [f"{swapfile} none swap sw 0 0"]


# ---------------------------------------------------------------------------
# P1-5: map_to_sudoers_wrapper bare non-root command rewriting
# ---------------------------------------------------------------------------


def test_p1_5_map_to_sudoers_wrapper_rewrites_bare_nonroot_commands(monkeypatch):
    ops_dir = str(AGENT_DIR / "sudoers-ops")
    monkeypatch.setattr(runner.os, "geteuid", lambda: 1000)

    cases = [
        (["systemctl", "restart", "nginx"], ["sudo", "-n", f"{ops_dir}/op_systemctl_restart.sh", "nginx"]),
        (["systemctl", "reload", "nginx"], ["sudo", "-n", f"{ops_dir}/op_nginx_reload.sh"]),
        (["systemctl", "reload", "caddy"], ["sudo", "-n", f"{ops_dir}/op_caddy_reload.sh"]),
        (["nginx", "-t"], ["sudo", "-n", f"{ops_dir}/op_nginx_test.sh"]),
        (["ufw", "status"], ["sudo", "-n", f"{ops_dir}/op_ufw.sh", "status"]),
        (["docker", "info"], ["sudo", "-n", f"{ops_dir}/op_docker_readonly.sh", "info"]),
        (["docker", "ps"], ["sudo", "-n", f"{ops_dir}/op_docker_readonly.sh", "ps"]),
        (["docker", "restart", "web-1"], ["sudo", "-n", f"{ops_dir}/op_docker_restart.sh", "web-1"]),
        (["journalctl", "-n", "50", "-u", "nginx"], ["sudo", "-n", f"{ops_dir}/op_journalctl.sh", "nginx"]),
    ]
    for raw, expected in cases:
        assert runner.map_to_sudoers_wrapper(raw) == expected

    # Unprivileged utility commands remain completely untouched
    assert runner.map_to_sudoers_wrapper(["df", "-h"]) == ["df", "-h"]
    assert runner.map_to_sudoers_wrapper(["git", "status"]) == ["git", "status"]

    # Root euid leaves bare commands unwrapped
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    assert runner.map_to_sudoers_wrapper(["nginx", "-t"]) == ["nginx", "-t"]


# ---------------------------------------------------------------------------
# P1-6: AgentConfig.update_token strict validation
# ---------------------------------------------------------------------------


def test_p1_6_update_token_validates_and_preserves_on_bad_input(tmp_path, monkeypatch):
    monkeypatch.setenv("LOGXAL_SERVER_ID", "srv-tok")
    monkeypatch.setenv("LOGXAL_SERVER_TOKEN", "initial_valid_token_1234567890")
    import config as config_mod

    env_path = tmp_path / "config.env"
    env_path.write_text("LOGXAL_SERVER_TOKEN=initial_valid_token_1234567890\n", encoding="utf-8")
    monkeypatch.setattr(config_mod, "_detect_env_file", lambda: str(env_path))
    monkeypatch.setattr(config_mod, "_ROTATED_TOKEN_OVERRIDE", str(tmp_path / "token.env"))

    cfg = config_mod.AgentConfig()
    client = SimpleNamespace(headers={"Authorization": f"Bearer {cfg.server_token}"})

    bad_tokens = [
        "",
        "short_tok",
        12345678901234567890,
        "valid_token_1234567890\nLOGXAL_INJECT=1",
        "bad token with spaces 123456",
        "bad$token;whoami123456",
        "a" * 513,
    ]
    for bad in bad_tokens:
        cfg.update_token(bad, client=client)  # type: ignore[arg-type]
        assert cfg.server_token == "initial_valid_token_1234567890"
        assert client.headers["Authorization"] == "Bearer initial_valid_token_1234567890"
        assert "LOGXAL_INJECT" not in env_path.read_text(encoding="utf-8")

    # Valid token updates attribute, client Authorization header, and config file
    good_token = "rotated_valid_Token-01.23/abc=="
    cfg.update_token(good_token, client=client)
    assert cfg.server_token == good_token
    assert client.headers["Authorization"] == f"Bearer {good_token}"
    assert f"LOGXAL_SERVER_TOKEN={good_token}" in env_path.read_text(encoding="utf-8")
