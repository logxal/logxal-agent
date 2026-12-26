"""Security hardening regression tests for Logxal Agent (Waves 2-4)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from executor import runner, safe_log_reader, whitelist  # noqa: E402
from utils import redactor, spool, ws_client  # noqa: E402
from utils.runtime_policy import LOCAL_POLICY_VERSION, is_remote_actions_disabled  # noqa: E402


def test_command_journal_dedup_and_startup_reconciliation(tmp_path):
    db_file = tmp_path / "cmd_journal.db"
    journal = spool.CommandExecutionJournal(db_path=str(db_file))

    started, cached = journal.try_begin("cmd-1", "nonce-1")
    assert started is True
    assert cached is None

    # Second begin for in-flight command is blocked
    started_dup, cached_dup = journal.try_begin("cmd-1", "nonce-1")
    assert started_dup is False
    assert cached_dup is None

    journal.mark_completed("cmd-1", {"exit_code": 0, "stdout": "restarted", "stderr": "", "success": True})
    started_done, cached_done = journal.try_begin("cmd-1", "nonce-2")
    assert started_done is False
    assert cached_done is not None
    assert cached_done["stdout"] == "restarted"

    # Simulated crash leaves another command in 'running' state; startup reconciles it
    journal.try_begin("cmd-crashed", "nonce-c")
    reconciled = journal.reconcile_interrupted_on_startup()
    assert reconciled == 1
    started_after, cached_after = journal.try_begin("cmd-crashed", "nonce-c2")
    assert started_after is False
    assert cached_after["error"] == "interrupted_during_agent_restart"
    assert cached_after["success"] is False


def test_remote_whitelist_cannot_widen_execution(monkeypatch):
    monkeypatch.setenv("LOGXAL_SERVER_ID", "00000000-0000-0000-0000-000000000001")
    monkeypatch.setenv("LOGXAL_SERVER_TOKEN", "tok-test-12345")
    from config import AgentConfig

    cfg = AgentConfig()
    initial = list(cfg.command_whitelist)
    cfg.update_from_backend(
        {
            "command_whitelist": ["cat /etc/shadow", "rm -rf /", "sudo bash"],
            "remote_actions_disabled": True,
        }
    )
    assert cfg.command_whitelist == initial
    assert cfg.remote_actions_disabled is True

    for dangerous in ("cat /etc/shadow", "rm -rf /", "sudo bash"):
        ok, _ = whitelist.is_command_whitelisted(dangerous, ["cat /etc/shadow", "rm -rf /", "sudo bash"])
        assert ok is False


def test_ufw_du_and_sudoers_install_hardening():
    # Dangerous open UFW rules blocked
    assert whitelist.is_command_whitelisted("sudo ufw disable", [])[0] is False
    assert whitelist.is_command_whitelisted("sudo ufw allow from any to any", [])[0] is False
    assert whitelist.is_command_whitelisted("sudo ufw allow 99999/tcp", [])[0] is False
    # Structured single-port allow and read-only status allowed
    assert whitelist.is_command_whitelisted("sudo ufw allow 443/tcp", [])[0] is True
    assert whitelist.is_command_whitelisted("sudo ufw allow 80", [])[0] is True
    assert whitelist.is_command_whitelisted("sudo ufw status verbose", [])[0] is True

    rewritten = runner.map_to_sudoers_wrapper(["sudo", "ufw", "status", "verbose"])
    assert rewritten[1].endswith("op_ufw.sh")
    assert rewritten[2] == "status-verbose"

    # du -sh /var/log accepted without glob; du -sh /var/log/* rejected
    assert whitelist.is_command_whitelisted("du -sh /var/log", [])[0] is True
    assert whitelist.is_command_whitelisted("du -sh /var/log/*", [])[0] is False

    # install.sh must never re-add docker group to service user, and sudoers wraps docker helpers
    install_sh = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    update_sh = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")
    assert "usermod -aG docker" not in install_sh
    assert "usermod -aG docker" not in update_sh
    assert "op_docker_readonly.sh" in install_sh
    assert "op_docker_deploy.sh" in install_sh
    assert (AGENT_DIR / "sudoers-ops" / "op_docker_readonly.sh").is_file()
    assert (AGENT_DIR / "sudoers-ops" / "op_docker_deploy.sh").is_file()


def test_safe_log_reader_blocks_secrets_symlinks_and_caps_bytes(tmp_path, monkeypatch):
    # Deny sensitive prefixes & files lexically
    for bad_path in (
        "/etc/logxal/config.env",
        "/etc/shadow",
        "/opt/logxal-apps/demo/.env",
        "/opt/logxal-apps/demo/config.env",
        "/var/log/../etc/passwd",
        "/var/log/app.key",
    ):
        ok, _, reason = safe_log_reader.read_safe_log_tail(bad_path)
        assert ok is False, f"Expected denial for {bad_path}, got ok=True ({reason})"

    # Physical symlink & bounded reverse-EOF read + secret redaction
    monkeypatch.setattr(safe_log_reader, "ALLOWED_LOG_PREFIXES", (str(tmp_path) + "/",))
    secret_file = tmp_path / "secret.env"
    secret_file.write_text("SECRET=should_not_read", encoding="utf-8")
    symlink_log = tmp_path / "app.log"
    os.symlink(secret_file, symlink_log)

    ok_sym, _, _ = safe_log_reader.read_safe_log_tail(str(symlink_log), lines=20)
    assert ok_sym is False

    real_log = tmp_path / "service.log"
    lines = [f"2026-12-01 INFO line {i}" for i in range(40)]
    lines.append("ERROR connecting postgres://appuser:VerySecret99@10.0.0.5:5432/prod Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abcdefghijk.lmnopqrstuv")
    real_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    ok_real, content, err = safe_log_reader.read_safe_log_tail(str(real_log), lines=5)
    assert ok_real is True, err
    assert "VerySecret99" not in content
    assert "postgres://appuser:***REDACTED***@10.0.0.5:5432/prod" in content
    assert "Bearer ***REDACTED***" in content
    assert len(content.splitlines()) <= 5


def test_redactor_strips_ansi_and_secrets():
    dirty = "\x1b[31mFATAL\x1b[0m DATABASE_URL=postgres://u:pw@db:5432/app sk-proj-abcdefghijklmnopqrstuvwx"
    cleaned = redactor.scrub_secrets(dirty)
    assert "\x1b" not in cleaned
    assert "pw@" not in cleaned
    assert "sk-proj-" not in cleaned


def test_local_kill_switch_file_and_dashboard_flag(tmp_path, monkeypatch):
    ks_file = tmp_path / "disable-remote-actions"
    monkeypatch.setenv("LOGXAL_DISABLE_REMOTE_ACTIONS_FILE", str(ks_file))
    cfg = SimpleNamespace(remote_actions_disabled=False)

    assert is_remote_actions_disabled(cfg)[0] is False

    ks_file.write_text("disabled", encoding="utf-8")
    disabled, reason = is_remote_actions_disabled(cfg)
    assert disabled is True
    assert str(ks_file) in reason

    ks_file.unlink()
    cfg.remote_actions_disabled = True
    disabled2, reason2 = is_remote_actions_disabled(cfg)
    assert disabled2 is True
    assert "dashboard kill switch" in reason2


def test_extract_restarted_target_handles_sudo_and_wrappers():
    assert runner._extract_restarted_target(["sudo", "-n", "systemctl", "restart", "nginx.service"]) == "nginx"
    assert runner._extract_restarted_target(["docker", "restart", "web-app"]) == "web-app"
    assert (
        runner._extract_restarted_target(
            ["sudo", "/opt/logxal/logxal-agent/sudoers-ops/op_docker_restart.sh", "api-1"]
        )
        == "api-1"
    )
    assert runner._extract_restarted_target(["systemctl", "status", "nginx"]) is None


@pytest.mark.asyncio
async def test_dispatcher_fast_diag_lane_not_blocked_by_build_or_cmd_slots():
    dispatcher = ws_client.AsyncCommandDispatcher(
        max_concurrent_commands=1,
        max_concurrent_builds=1,
        max_concurrent_diagnostics=2,
    )
    build_started = asyncio.Event()
    release_build = asyncio.Event()
    diag_finished = asyncio.Event()

    async def fake_process(client, cfg, cmd, *, log_sender=None, cancel_event=None, run_event=None):
        if cmd["command_id"] == "build-1":
            build_started.set()
            await release_build.wait()
        elif cmd["command_id"] == "diag-1":
            diag_finished.set()

    with patch("utils.ws_client.process_command", side_effect=fake_process):
        dispatcher.dispatch(
            object(),
            SimpleNamespace(remote_actions_disabled=False),
            {"command_id": "build-1", "command_text": "docker compose build"},
        )
        await build_started.wait()

        # Saturated heavy lane does NOT delay fast tail_log diagnostic lane
        dispatcher.dispatch(
            object(),
            SimpleNamespace(remote_actions_disabled=False),
            {"command_id": "diag-1", "command_text": "tail -n 20 /var/log/syslog", "action_type": "tail_log"},
        )
        await asyncio.wait_for(diag_finished.wait(), timeout=1.0)
        assert build_started.is_set()
        assert diag_finished.is_set()
        assert not release_build.is_set()
        release_build.set()
        await dispatcher.shutdown()


@pytest.mark.asyncio
async def test_ws_disconnect_revoked_and_diag_rpc_tail_log(tmp_path, monkeypatch):
    monkeypatch.setattr(safe_log_reader, "ALLOWED_LOG_PREFIXES", (str(tmp_path) + "/",))
    logf = tmp_path / "syslog"
    logf.write_text("line1\nTOKEN=super_secret_val_999\n", encoding="utf-8")

    class _FakeWS:
        def __init__(self):
            self.sent = []
            self.closed = False

        async def send(self, txt):
            self.sent.append(json.loads(txt))

        async def close(self):
            self.closed = True

    ws = _FakeWS()
    run_event = asyncio.Event()
    run_event.set()
    cfg = SimpleNamespace(remote_actions_disabled=False, watched_log_paths=[str(logf)])

    await ws_client._handle_message(
        ws,
        {"type": "diag_rpc", "request_id": "r1", "op": "tail_log", "path": str(logf), "lines": 10},
        client=object(),
        config=cfg,
        run_event=run_event,
    )
    assert len(ws.sent) == 1
    assert ws.sent[0]["ok"] is True
    assert "super_secret_val_999" not in ws.sent[0]["content"]
    assert "***REDACTED***" in ws.sent[0]["content"]

    await ws_client._handle_message(
        ws,
        {"type": "disconnect_revoked", "reason": "rotated"},
        client=object(),
        config=cfg,
        run_event=run_event,
    )
    assert ws.closed is True
    assert LOCAL_POLICY_VERSION == "2026-12-v1"


@pytest.mark.asyncio
async def test_runner_tail_does_not_raise_agent_config_name_error(monkeypatch, tmp_path):
    """Audit Fix #2: execute_command and execute_command_streaming must not fail with NameError."""
    from executor import runner, safe_log_reader

    log_dir = tmp_path / "var" / "log"
    log_dir.mkdir(parents=True)
    log_file = log_dir / "app.log"
    log_file.write_text("line1\npassword=topsecret123\nline3\n", encoding="utf-8")

    monkeypatch.setattr(safe_log_reader, "ALLOWED_LOG_PREFIXES", (str(log_dir) + "/",))
    res_sync = runner.execute_command(f"tail -n 5 {log_file}", watched_paths=[str(log_file)])
    assert res_sync.exit_code == 0
    assert "topsecret123" not in res_sync.stdout
    assert "line3" in res_sync.stdout

    res_async = await runner.execute_command_streaming(
        f"tail -n 5 {log_file}", watched_paths=[str(log_file)]
    )
    assert res_async.exit_code == 0
    assert "topsecret123" not in res_async.stdout
    assert "line3" in res_async.stdout


def test_op_docker_deploy_blocks_mount_glued_v_and_space_flags():
    """Audit Fix #3: op_docker_deploy.sh and whitelist.py must reject container escape vectors."""
    import subprocess
    from pathlib import Path
    from executor.whitelist import is_command_whitelisted

    wrapper = Path(__file__).resolve().parents[1] / "sudoers-ops" / "op_docker_deploy.sh"
    bad_argvs = [
        ["run", "--rm", "--mount", "type=bind,source=/,target=/host", "alpine", "id"],
        ["run", "--rm", "-v/:/host", "alpine", "id"],
        ["run", "--rm", "--cap-add", "SYS_ADMIN", "alpine", "id"],
        ["run", "--rm", "--pid", "host", "alpine", "id"],
        ["run", "--rm", "--device", "/dev/sda:/dev/sda", "alpine", "id"],
        ["run", "--rm", "--privileged=1", "alpine", "id"],
        ["buildx", "build", "--output", "type=local,dest=/etc/cron.d", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--secret", "id=s,src=/etc/shadow", "/opt/logxal-apps/demo"],
    ]
    for argv in bad_argvs:
        proc = subprocess.run(["bash", str(wrapper), *argv], capture_output=True, text=True)
        assert proc.returncode != 0, f"op_docker_deploy.sh unexpectedly allowed {argv}"
        cmd_str = "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh " + " ".join(argv)
        ok, _ = is_command_whitelisted(cmd_str, [])
        assert not ok, f"whitelist.py unexpectedly allowed {cmd_str}"

    # Legitimate deploy_runner temp --env-file and --secret paths must be allowed
    ok_env, _ = is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh run -d --env-file /var/lib/logxal/tmp/logxal_run_demo_123 nginx:alpine",
        [],
    )
    assert ok_env is True
    ok_sec, _ = is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh buildx build --secret id=env_file,src=/var/lib/logxal/tmp/logxal_sec_123 /opt/logxal-apps/demo",
        [],
    )
    assert ok_sec is True


def test_systemctl_restart_and_nginx_test_sudoers_wrappers():
    """P0-1 regression: sudo systemctl restart <unit> and sudo nginx -t route through hardened wrappers."""
    import subprocess

    wrapper = AGENT_DIR / "sudoers-ops" / "op_systemctl_restart.sh"
    assert wrapper.is_file()

    rewritten_caddy = runner.map_to_sudoers_wrapper(["sudo", "systemctl", "restart", "caddy"])
    assert rewritten_caddy[0] == "sudo"
    assert rewritten_caddy[1].endswith("op_systemctl_restart.sh")
    assert rewritten_caddy[2] == "caddy"

    rewritten_svc = runner.map_to_sudoers_wrapper(["sudo", "systemctl", "restart", "nginx.service"])
    assert rewritten_svc[1].endswith("op_systemctl_restart.sh")
    assert rewritten_svc[2] == "nginx.service"

    rewritten_nginx_t = runner.map_to_sudoers_wrapper(["sudo", "nginx", "-t"])
    assert rewritten_nginx_t[1].endswith("op_nginx_test.sh")

    assert runner._extract_restarted_target(rewritten_svc) == "nginx"
    assert runner._extract_restarted_target(rewritten_caddy) == "caddy"

    ok_wl, _ = whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_systemctl_restart.sh mariadb",
        [],
    )
    assert ok_wl is True

    for bad_unit in ("sshd", "ssh.service", "ufw", "nginx;id", "../etc/passwd", "unlisted-random-unit"):
        proc = subprocess.run(["bash", str(wrapper), bad_unit], capture_output=True, text=True)
        assert proc.returncode != 0, f"op_systemctl_restart.sh unexpectedly allowed {bad_unit}"


def test_pm2_strict_token_validation():
    """Verify pm2 commands enforce strict paths/flags/tokens and block binary smuggling."""
    allowed_cmds = [
        "pm2 start /opt/logxal-apps/myapp/index.js --name myapp --cwd /opt/logxal-apps/myapp",
        "pm2 start /opt/logxal-apps/myapp/ecosystem.config.js --name myapp",
        "pm2 restart all",
        "pm2 restart myapp",
        "pm2 stop myapp",
        "pm2 logs myapp --lines 50 --nostream",
    ]
    for cmd in allowed_cmds:
        ok, err = whitelist.is_command_whitelisted(cmd, [])
        assert ok is True, f"Expected pm2 command allowed: {cmd} ({err})"

    blocked_cmds = [
        "pm2 start bash -- -c id",
        "pm2 start python3 -- -c 'print(1)'",
        "pm2 start sh",
        "pm2 start /bin/bash",
        "pm2 start /etc/passwd",
        "pm2 start /opt/logxal-apps/myapp/index.js --interpreter /bin/sh",
        "pm2 start /opt/logxal-apps/myapp/index.js -x",
        "pm2 start /opt/logxal-apps/myapp/index.js --watch",
        "pm2 start /opt/logxal-apps/myapp/index.js -- --eval evil",
        "pm2 start /opt/logxal-apps/myapp/index.js --cwd /etc",
        "pm2 restart \"app;id\"",
        "pm2 restart myapp --update-env",
        "pm2 stop myapp --force",
        "pm2 logs myapp --lines 9999",
        "pm2 logs /etc/shadow",
        "pm2 delete all",
    ]
    for cmd in blocked_cmds:
        ok, _ = whitelist.is_command_whitelisted(cmd, [])
        assert ok is False, f"Blocked pm2 command was unexpectedly allowed: {cmd}"


def test_exact_safe_commands_and_parameterized_validators():
    """Verify EXACT_SAFE_COMMANDS + bounded sleep/df/docker-image-inspect/pkill/compose down."""
    assert isinstance(whitelist.EXACT_SAFE_COMMANDS, frozenset)
    assert "docker compose down" not in whitelist.EXACT_SAFE_COMMANDS

    allowed_cmds = [
        "docker --version",
        "docker compose version",
        "docker buildx version",
        "docker info",
        "docker info --format '{{.ServerVersion}}'",
        "docker info --format '{{.CgroupDriver}}'",
        "sleep 1",
        "sleep 3",
        "sleep 12",
        "sleep 60",
        "df -h",
        "df -h 2>/dev/null || true",
        "df -PB1 /opt/logxal-apps/myapp",
        "df -B1 /",
        "docker image inspect nginx:latest",
        "docker image inspect logxal/my-app:abc123",
        "docker image inspect ghcr.io/org/web:v1.2.3",
        "pkill -TERM -f 'docker compose'",
        "pkill -TERM -f 'docker compose -p my-app'",
        "pkill -TERM -f \"docker compose -f /opt/logxal-apps/myapp/docker-compose.yml\"",
        "docker compose down",
        "docker compose -p my-app -f /opt/logxal-apps/my-app/logxal-compose.yml down --remove-orphans",
    ]
    for cmd in allowed_cmds:
        ok, err = whitelist.is_command_whitelisted(cmd, [])
        assert ok is True, f"Expected command allowed: {cmd} ({err})"

    blocked_cmds = [
        "docker info --format '{{json .}}'",
        "docker info --format '{{.MemTotal}}'",
        "docker info --help",
        "sudo systemctl restart docker sshd",
        "docker compose down --volumes -f /etc/passwd",
        "docker compose down -f /etc/passwd",
        "docker compose down /etc/shadow",
        "sleep 0",
        "sleep -1",
        "sleep 61",
        "sleep 99999",
        "df /etc/shadow",
        "df -h /etc/shadow",
        "df --output=target /",
        "docker image inspect --format '{{.}}' alpine",
        "docker image inspect --format={{.Id}} nginx:latest",
        "pkill -9 -f 'docker compose'",
        "pkill -TERM -f nginx",
        "pkill -TERM -f logxal-agent",
        "pkill -TERM -f 'docker compose -f /etc/shadow'",
    ]
    for cmd in blocked_cmds:
        ok, _ = whitelist.is_command_whitelisted(cmd, [])
        assert ok is False, f"Dangerous prefix/param bypass allowed: {cmd}"


def test_dump_restore_inner_cmd_blocks_escapes_and_secret_reads():
    """Verify --dump-cmd / --restore-cmd token validator covers real DB ops & blocks escapes (AG-01)."""
    good_inner = [
        "pg_dump -Fc mydb -f /tmp/logxal-backup-1.dump",
        "pg_restore --clean --if-exists -d mydb /tmp/logxal-restore-1.dump",
        "mysqldump --single-transaction mydb -r /tmp/logxal-backup-1.sql",
        "mysql mydb < /tmp/logxal-restore-1.sql",
        "cp /opt/logxal-apps/app/data.db /tmp/logxal-backup-1.db",
        "cp /tmp/logxal-restore-1.db /opt/logxal-apps/app/data.db",
        "tar czf /tmp/logxal-backup-1.tar.gz /opt/logxal-apps/app/uploads",
        "tar xzf /tmp/logxal-restore-1.tar.gz -C /var/lib/docker/volumes/myvol/_data",
    ]
    for inner in good_inner:
        assert whitelist._is_safe_dump_or_restore_inner_cmd(inner) is True, f"Rejected valid inner cmd: {inner}"

    # AG-01: raw docker run inner commands (especially --network host / -v /tmp:/tmp) are unconditionally denied
    bad_inner = [
        "docker run --rm -v /tmp:/tmp --network host -e DB_URI postgres:15-alpine sh -c 'pg_dump -Fc \"$DB_URI\" -f /tmp/logxal-backup-1.dump'",
        "docker run --rm -i -v /tmp:/tmp --network host -e DB_URI mysql:8-debian sh -c 'mysql \"$DB_URI\" < /tmp/logxal-restore-1.sql'",
        "docker run --rm --privileged alpine id",
        "docker run --rm -v /:/host postgres:15-alpine sh -c 'cat /host/etc/shadow'",
        "docker run --rm -v /var/run/docker.sock:/var/run/docker.sock postgres:15-alpine sh -c 'pg_dump a'",
        "docker run --rm --mount type=bind,source=/,target=/mnt postgres:15-alpine sh -c 'pg_dump a'",
        "docker run --rm -v /tmp:/tmp alpine:latest sh -c 'id'",
        "cp /etc/shadow /tmp/logxal-backup-1.db",
        "cp /etc/logxal/config.env /tmp/logxal-backup-1.db",
        "cp /root/.ssh/id_rsa /tmp/logxal-backup-1.db",
        "cp /opt/logxal-apps/app/.env /tmp/logxal-backup-1.db",
        "tar czf /tmp/logxal-backup-1.tar.gz --checkpoint=1 --checkpoint-action=exec=id /opt/logxal-apps/app/uploads",
        "tar xzf /tmp/logxal-restore-1.tar.gz -C /etc",
        "mysql mydb < /etc/shadow",
        "pg_dump -Fc mydb -f /etc/cron.d/pwn",
    ]
    for inner in bad_inner:
        assert whitelist._is_safe_dump_or_restore_inner_cmd(inner) is False, f"Allowed unsafe inner cmd: {inner}"

    # AG-01: parameterized op_backup_ops.sh + executor.backup/restore --op commands are allowed
    assert whitelist.is_command_whitelisted(
        "python3 -m executor.backup --op dump-pg --target prod_db --output-file /var/lib/logxal/backup-staging/logxal-backup-1.dump --network logxal-net",
        [],
    )[0] is True
    assert whitelist.is_command_whitelisted(
        "python3 -m executor.restore --op restore-mysql --target prod_db --output-file /var/lib/logxal/backup-staging/logxal-restore-1.sql --network logxal-net",
        [],
    )[0] is True
    assert whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh dump-pg --target prod_db --output /var/lib/logxal/backup-staging/logxal-backup-1.dump --network logxal-net",
        [],
    )[0] is True
    assert whitelist.is_command_whitelisted(
        "python3 -m executor.backup --op dump-pg --target prod_db --output-file /var/lib/logxal/backup-staging/logxal-backup-1.dump --network host",
        [],
    )[0] is False
    assert whitelist.is_command_whitelisted(
        "sudo /opt/logxal/logxal-agent/sudoers-ops/op_backup_ops.sh dump-pg --target prod_db --output /var/lib/logxal/backup-staging/logxal-backup-1.dump --network host",
        [],
    )[0] is False


def test_uninstall_wrapper_uses_nofollow_and_0700_mode(tmp_path, monkeypatch):
    """Verify logxal-uninstall wrapper enforces O_NOFOLLOW and strict 0o700 permissions."""
    import stat
    from executor import poller

    spawned = []
    monkeypatch.setattr(
        poller.subprocess,
        "Popen",
        lambda args, **kwargs: spawned.append((args, kwargs)),
    )

    wrapper_file = tmp_path / "logxal-uninstall-wrapper.sh"
    assert poller._write_and_spawn_uninstall_wrapper(str(wrapper_file), pid=4242) is True
    assert wrapper_file.exists()
    assert stat.S_IMODE(os.stat(wrapper_file).st_mode) == 0o700
    assert len(spawned) == 1
    assert spawned[0][1].get("shell") is False

    # Symlink target MUST be denied without executing Popen or modifying target
    secret_target = tmp_path / "sensitive.txt"
    secret_target.write_text("do-not-touch", encoding="utf-8")
    symlink_wrapper = tmp_path / "symlink-wrapper.sh"
    os.symlink(secret_target, symlink_wrapper)

    spawned.clear()
    assert poller._write_and_spawn_uninstall_wrapper(str(symlink_wrapper), pid=4242) is False
    assert spawned == []
    assert secret_target.read_text(encoding="utf-8") == "do-not-touch"


