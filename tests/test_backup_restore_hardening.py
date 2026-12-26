"""Security regression tests for backup/restore symlink confinement, bounded shredding, timeouts, redaction, and deploy runner reliability."""

from __future__ import annotations

import asyncio
import os
import shutil
import stat
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from executor import backup as backup_exec
from executor import deploy_runner
from executor import restore as restore_exec
from utils import backup_crypto


def test_validate_tmp_artifact_path_rejects_traversal_and_external_paths(tmp_path):
    bad_paths = [
        "",
        "/etc/passwd",
        "/tmp/other-prefix.sql",
        "/var/tmp/logxal-1.sql",
        "relative.sql",
        "/tmp/logxal-/../etc/passwd",
        "/tmp/logxal-work/../evil.sql",
        "/tmp/logxal-work/./evil.sql",
        "/tmp/logxal-bad\x00.sql",
        "/tmp/logxal-dir/",
        "/tmp//logxal-double.sql",
    ]
    for candidate in bad_paths:
        with pytest.raises(ValueError):
            backup_crypto.validate_tmp_artifact_path(candidate)

    valid_prefix = f"{tmp_path}/logxal-"
    good_path = f"{valid_prefix}ok.sql"
    assert (
        backup_crypto.validate_tmp_artifact_path(good_path, allowed_prefixes=(valid_prefix,))
        == good_path
    )


def test_validate_tmp_artifact_path_rejects_symlink_target_and_symlink_parent(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("KEEP_ME")

    allowed_prefix = f"{tmp_path}/logxal-"
    sym_file = tmp_path / "logxal-sym.sql"
    os.symlink(victim, sym_file)
    with pytest.raises(ValueError, match="symlink"):
        backup_crypto.validate_tmp_artifact_path(str(sym_file), allowed_prefixes=(allowed_prefix,))

    external_dir = tmp_path / "external_dir"
    external_dir.mkdir()
    sym_parent = tmp_path / "logxal-linkeddir"
    os.symlink(external_dir, sym_parent)
    with pytest.raises(ValueError, match="symlink"):
        backup_crypto.validate_tmp_artifact_path(
            f"{sym_parent}/dump.sql",
            allowed_prefixes=(allowed_prefix,),
        )


def test_backup_and_restore_flows_abort_before_subprocess_on_invalid_or_symlink_path(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("SENSITIVE_DATA")

    # Outside /tmp/logxal- must abort before invoking any command
    with patch.object(backup_exec.subprocess, "run") as mock_b_run:
        with pytest.raises(SystemExit) as b_exc:
            backup_exec.run_backup_flow(
                dump_cmd="pg_dump app",
                encrypt_key="11" * 32,
                upload_url="https://s3.example.com/put?X-Amz-Signature=sig123",
                output_file=str(victim),
            )
        assert b_exc.value.code == 1
        assert mock_b_run.call_count == 0
    assert victim.read_text() == "SENSITIVE_DATA"

    # Symlink under allowed prefix must fail fast too
    with patch.object(restore_exec.subprocess, "run") as mock_r_run:
        with pytest.raises(SystemExit) as r_exc:
            restore_exec.run_restore_flow(
                restore_cmd=f"mysql db < {victim}",
                decrypt_key="22" * 32,
                download_url="https://s3.example.com/get?X-Amz-Signature=sig123",
                output_file=str(tmp_path / "outside.sql"),
            )
        assert r_exc.value.code == 1
        assert mock_r_run.call_count == 0

    # Redirect input path outside /tmp/logxal- must be rejected even if output_file looks valid
    with patch.object(restore_exec.subprocess, "run") as mock_r2_run:
        with pytest.raises(SystemExit) as r2_exc:
            restore_exec.run_restore_flow(
                restore_cmd="mysql db < /etc/shadow",
                decrypt_key="22" * 32,
                download_url="https://s3.example.com/get?X-Amz-Signature=sig123",
                output_file="/tmp/logxal-valid-output.sql",
            )
        assert r2_exc.value.code == 1
        assert mock_r2_run.call_count == 0


def test_backup_crypto_refuses_symlinks_and_enforces_0600_mode(tmp_path):
    key_hex = "33" * 32
    src = tmp_path / "plain.sql"
    src.write_bytes(b"SELECT 42;\n")
    enc = tmp_path / "plain.sql.enc"
    dec = tmp_path / "plain.sql.dec"

    backup_crypto.encrypt_file(str(src), str(enc), key_hex)
    assert (os.stat(enc).st_mode & 0o777) == 0o600
    backup_crypto.decrypt_file(str(enc), str(dec), key_hex)
    assert (os.stat(dec).st_mode & 0o777) == 0o600
    assert dec.read_bytes() == b"SELECT 42;\n"

    victim = tmp_path / "victim.bin"
    victim.write_bytes(b"UNTOUCHED")
    sym_out = tmp_path / "sym_out.enc"
    os.symlink(victim, sym_out)
    with pytest.raises((ValueError, OSError)):
        backup_crypto.encrypt_file(str(src), str(sym_out), key_hex)
    assert victim.read_bytes() == b"UNTOUCHED"

    sym_in = tmp_path / "sym_in.enc"
    os.symlink(enc, sym_in)
    with pytest.raises((ValueError, OSError)):
        backup_crypto.decrypt_file(str(sym_in), str(tmp_path / "out2.sql"), key_hex)


@pytest.mark.parametrize(
    "shred_fn",
    [
        backup_exec._shred_and_remove,
        restore_exec._shred_and_remove,
        deploy_runner._shred_file,
    ],
)
def test_shred_helpers_refuse_symlinks_and_shred_in_bounded_64k_chunks(tmp_path, shred_fn):
    victim = tmp_path / "victim.secret"
    victim.write_bytes(b"TOP_SECRET_VALUE")
    sym = tmp_path / "logxal-symlink.tmp"
    os.symlink(victim, sym)

    shred_fn(str(sym))
    assert victim.exists()
    assert victim.read_bytes() == b"TOP_SECRET_VALUE"
    assert sym.is_symlink()
    sym.unlink()

    big_file = tmp_path / "big_artifact.bin"
    payload = b"ABCD" * 50000  # 200,000 bytes (> 3x 64 KiB chunk)
    big_file.write_bytes(payload)

    write_sizes: list[int] = []
    real_fdopen = os.fdopen

    class _CountingFileWrapper:
        def __init__(self, inner):
            self._inner = inner

        def __enter__(self):
            self._inner.__enter__()
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            return self._inner.__exit__(exc_type, exc_val, exc_tb)

        def fileno(self):
            return self._inner.fileno()

        def write(self, data):
            write_sizes.append(len(data))
            return self._inner.write(data)

        def flush(self):
            return self._inner.flush()

    def _spy_fdopen(fd, mode="r", *args, **kwargs):
        fh = real_fdopen(fd, mode, *args, **kwargs)
        if "r+b" in mode:
            return _CountingFileWrapper(fh)
        return fh

    with patch.object(backup_crypto.os, "fdopen", side_effect=_spy_fdopen):
        shred_fn(str(big_file))

    assert not big_file.exists()
    assert len(write_sizes) == 4  # 65536 * 3 + 3392
    assert max(write_sizes) == 65536
    assert sum(write_sizes) == len(payload)


def test_backup_timeout_and_secret_redaction(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (f"{tmp_path}/",))
    monkeypatch.setenv("LOGXAL_BACKUP_CMD_TIMEOUT_SECONDS", "12")
    monkeypatch.setenv("LOGXAL_BACKUP_TRANSFER_TIMEOUT_SECONDS", "34")

    dump_path = tmp_path / "logxal-timeout.sql"
    enc_path = tmp_path / "logxal-timeout.sql.enc"
    dump_path.write_bytes(b"SECRET_DUMP")
    enc_path.write_bytes(b"SECRET_ENC")

    secret_sig = "deadbeefcafebabe998877"
    upload_url = (
        f"https://bucket.s3.us-east-1.amazonaws.com/b.enc"
        f"?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIATESTKEY123&X-Amz-Signature={secret_sig}"
    )
    db_uri = "postgresql://logxal_user:SuperSecretDbPass99@db.internal:5432/prod"
    encrypt_key = "44" * 32

    def _timeout_run(cmd, **kwargs):
        assert kwargs.get("timeout") == 12
        raise subprocess.TimeoutExpired(
            cmd=cmd,
            timeout=12,
            stderr=f"fatal error connecting to {db_uri} upload={upload_url} key={encrypt_key}",
        )

    logged_errors: list[tuple[str, dict]] = []
    monkeypatch.setattr(backup_exec.logger, "error", lambda event, **kw: logged_errors.append((event, kw)))

    with patch.object(backup_exec.subprocess, "run", side_effect=_timeout_run):
        with pytest.raises(SystemExit) as exc:
            backup_exec.run_backup_flow(
                dump_cmd="pg_dump app",
                encrypt_key=encrypt_key,
                upload_url=upload_url,
                output_file=str(dump_path),
                db_uri=db_uri,
            )
    assert exc.value.code == 1
    # Cleanly shredded & removed in finally even on TimeoutExpired
    assert not dump_path.exists()
    assert not enc_path.exists()
    assert logged_errors and logged_errors[0][0] == "dump_timed_out"
    logged_stderr = logged_errors[0][1]["stderr"]
    assert secret_sig not in logged_stderr
    assert "AKIATESTKEY123" not in logged_stderr
    assert "SuperSecretDbPass99" not in logged_stderr
    assert encrypt_key not in logged_stderr


def test_restore_timeout_and_presigned_url_redaction(tmp_path, monkeypatch):
    monkeypatch.setattr(restore_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (f"{tmp_path}/",))
    monkeypatch.setenv("LOGXAL_BACKUP_TRANSFER_TIMEOUT_SECONDS", "25")

    out_path = tmp_path / "logxal-restore.sql"
    enc_path = tmp_path / "logxal-restore.sql.enc"
    out_path.write_bytes(b"PLAINTEXT_SECRET")
    enc_path.write_bytes(b"ENCRYPTED_SECRET")

    secret_sig = "presigned99887766"
    download_url = (
        f"https://bucket.s3.amazonaws.com/backup.enc"
        f"?X-Amz-Security-Token=FwoGZXIvYXdzE&X-Amz-Signature={secret_sig}"
    )

    logged_errors: list[tuple[str, dict]] = []
    monkeypatch.setattr(restore_exec.logger, "error", lambda event, **kw: logged_errors.append((event, kw)))

    def _fail_curl(cmd, **kwargs):
        assert kwargs.get("timeout") == 25
        assert "--connect-timeout" in cmd
        return SimpleNamespace(
            returncode=22,
            stdout="",
            stderr=f"curl: (22) failed on {download_url}",
        )

    with patch.object(restore_exec.subprocess, "run", side_effect=_fail_curl):
        with pytest.raises(SystemExit) as exc:
            restore_exec.run_restore_flow(
                restore_cmd=f"mysql prod < {out_path}",
                decrypt_key="55" * 32,
                download_url=download_url,
                output_file=str(out_path),
            )
    assert exc.value.code == 1
    assert not out_path.exists()
    assert not enc_path.exists()
    assert logged_errors and logged_errors[0][0] == "download_failed"
    assert secret_sig not in logged_errors[0][1]["stderr"]
    assert "FwoGZXIvYXdzE" not in logged_errors[0][1]["stderr"]


def test_op_docker_readonly_validates_subcommand_before_binary_lookup(tmp_path):
    script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "..",
        "sudoers-ops",
        "op_docker_readonly.sh",
    )
    syntax = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
    assert syntax.returncode == 0

    # Strip PATH down to empty temp dir so docker binary is unavailable (simulating CI/non-docker hosts)
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    bash_bin = shutil.which("bash") or "/bin/bash"
    clean_env = {"PATH": str(empty_bin)}

    bad = subprocess.run(
        [bash_bin, script, "run", "--rm", "alpine"],
        capture_output=True,
        text=True,
        env=clean_env,
    )
    assert bad.returncode != 0
    assert "Disallowed op_docker_readonly subcommand: run" in bad.stderr
    assert "docker binary not found" not in bad.stderr

    empty = subprocess.run([bash_bin, script], capture_output=True, text=True, env=clean_env)
    assert empty.returncode != 0
    assert "requires a subcommand" in empty.stderr


def test_deploy_runner_skips_certbot_for_generated_preview_domains(tmp_path):
    acme_dir = tmp_path / "acme"
    acme_dir.mkdir()
    avail = str(tmp_path / "sites-available" / "demo")
    link = str(tmp_path / "sites-enabled" / "demo")

    async def _run():
        with (
            patch.object(deploy_runner, "_check_nginx_domain_conflict", return_value=None),
            patch.object(deploy_runner, "_ensure_acme_webroot", return_value=str(acme_dir)),
            patch.object(deploy_runner, "_detect_nginx_vhost_paths", return_value=(avail, link, [])),
            patch.object(deploy_runner, "_write_privileged_proxy_file", new=AsyncMock()),
            patch.object(deploy_runner, "_run_privileged_op", new=AsyncMock(return_value=(0, "ok"))),
            patch.object(deploy_runner, "_certbot_cert_present", new=AsyncMock(return_value=False)) as mock_present,
            patch.object(deploy_runner, "_attempt_certbot_webroot", new=AsyncMock()) as mock_certbot,
        ):
            res = await deploy_runner._provision_nginx_site(
                app_name="demo",
                route_host="demo-203-0-113-5.sslip.io",
                routes=[{"paths": ["/"], "port": 3000}],
                tls_email="ops@example.com",
            )
            mock_present.assert_awaited_once_with("demo-203-0-113-5.sslip.io")
            mock_certbot.assert_not_awaited()
            assert res["ssl_active"] is False
            assert res["effective_url"] == "http://demo-203-0-113-5.sslip.io"
            assert "HTTP active" in res["ssl_warning"]

    asyncio.run(_run())


def test_validate_compose_file_security_fails_closed_on_invalid_yaml_and_oserror(tmp_path):
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text("services:\n  web:\n    image: nginx:alpine\n", encoding="utf-8")

    async def _run():
        # When PyYAML is unavailable AND docker compose raises OSError, validation must fail closed
        with (
            patch.dict("sys.modules", {"yaml": None}),
            patch.object(deploy_runner.shutil, "which", return_value="/usr/bin/docker"),
            patch.object(
                deploy_runner,
                "_run_exec_split",
                new=AsyncMock(side_effect=PermissionError("docker binary blocked")),
            ),
        ):
            with pytest.raises(ValueError, match="Compose security validation failed"):
                await deploy_runner._validate_compose_file_security(
                    str(compose_file),
                    str(tmp_path),
                    allow_caddy_labels=False,
                )

    asyncio.run(_run())


def test_validate_compose_file_security_tolerates_oserror_when_yaml_ast_ok(tmp_path):
    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(
        "services:\n  web:\n    image: nginx:alpine\n    ports:\n      - '8080:80'\n",
        encoding="utf-8",
    )

    mock_exec = AsyncMock(side_effect=PermissionError("docker binary blocked"))

    async def _run():
        with (
            patch.object(deploy_runner.shutil, "which", return_value="/usr/bin/docker"),
            patch.object(deploy_runner, "_run_exec_split", new=mock_exec),
        ):
            await deploy_runner._validate_compose_file_security(
                str(compose_file),
                str(tmp_path),
                allow_caddy_labels=False,
            )

    asyncio.run(_run())
    mock_exec.assert_awaited_once()
