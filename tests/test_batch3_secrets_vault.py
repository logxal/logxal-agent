"""Batch 3 regression tests: agent secret masking, one-time secret retrieval, and backup/restore isolation."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from executor import backup as backup_mod  # noqa: E402
from executor import restore as restore_mod  # noqa: E402
from executor.poller import process_command  # noqa: E402
from executor.runner import (  # noqa: E402
    _prepare_command_secret_context,
    _redact_command_for_log,
    _shred_temp_paths,
)


def test_redact_command_for_log_masks_inline_secrets():
    raw = (
        "DB_URI=postgresql://admin:Sup3rS3cret!@db.internal:5432/prod "
        "python3 -m executor.backup --encrypt-key deadbeef1234 --upload-url 'https://s3.example.com/k?X-Amz-Signature=abc'"
    )
    redacted = _redact_command_for_log(raw)
    assert "Sup3rS3cret!" not in redacted
    assert "deadbeef1234" not in redacted
    assert "X-Amz-Signature=abc" not in redacted
    assert "[REDACTED_SECRET]" in redacted

    git_raw = "git clone --depth 1 -b main https://x-access-token:ghp_SuperSecretToken999@github.com/org/repo /opt/logxal-apps/app"
    assert "ghp_SuperSecretToken999" not in _redact_command_for_log(git_raw)

    json_raw = json.dumps({"type": "deploy_job", "env_file_content": "JWT_SECRET=topsecret99"})
    assert "topsecret99" not in _redact_command_for_log(json_raw)


def test_prepare_command_secret_context_materializes_and_shreds_0600_files():
    args = ["python3", "-m", "executor.backup", "--dump-cmd", "pg_dump mydb", "--output-file", "/tmp/logxal-x.dump"]
    eff = ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh", *args]
    up_args, up_eff, up_env, tmps = _prepare_command_secret_context(
        args, eff, {"PATH": "/usr/bin"}, {"encrypt_key": "aa" * 32, "upload_url": "https://s3/put", "db_uri": "postgres://u:p@h/d"}
    )
    assert len(tmps) == 1
    sec_path = tmps[0]
    assert os.path.isfile(sec_path)
    assert stat.S_IMODE(os.stat(sec_path).st_mode) == 0o600
    assert up_args[-2:] == ["--secrets-file", sec_path]
    assert up_eff[-2:] == ["--secrets-file", sec_path]

    with open(sec_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    assert data["db_uri"] == "postgres://u:p@h/d"

    _shred_temp_paths(tmps)
    assert not os.path.exists(sec_path)


def test_prepare_git_secret_context_uses_askpass_not_argv():
    args = ["git", "clone", "https://github.com/org/private-repo", "/opt/logxal-apps/app"]
    eff = ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh", *args]
    up_args, up_eff, up_env, tmps = _prepare_command_secret_context(
        args, eff, {"PATH": "/usr/bin"}, {"git_token": "ghp_MySecretGitToken123"}
    )
    try:
        assert "ghp_MySecretGitToken123" not in " ".join(up_args)
        assert "ghp_MySecretGitToken123" not in " ".join(up_eff)
        ak_path = up_env["GIT_ASKPASS"]
        assert up_env["GIT_TERMINAL_PROMPT"] == "0"
        assert stat.S_IMODE(os.stat(ak_path).st_mode) == 0o700
        assert any(item == f"--askpass={ak_path}" for item in up_eff)
    finally:
        _shred_temp_paths(tmps)
    for p in tmps:
        assert not os.path.exists(p)


@pytest.mark.asyncio
async def test_poller_fetches_one_time_secrets_for_secret_ref():
    cmd_payload = json.dumps({"type": "write_file", "path": "/opt/logxal-apps/myapp/.env.logxal.abc123", "content": "", "secret_ref": True})
    cmd = {
        "command_id": "11111111-1111-1111-1111-111111111111",
        "command_text": cmd_payload,
        "approval_token": "tok-abc",
    }
    config = SimpleNamespace(command_whitelist=[])
    client = AsyncMock()

    claim_resp = MagicMock(status_code=200)
    claim_resp.json.return_value = {"status": "claimed", "lease_token": None}
    secret_resp = MagicMock(status_code=200)
    secret_resp.json.return_value = {"secrets": {"write_file_content": "API_KEY=real_secret_value_123\n"}}
    result_resp = MagicMock(status_code=200)

    async def _post(url, **kwargs):
        if url == "/agent/command/claim":
            return claim_resp
        if url == "/agent/command/11111111-1111-1111-1111-111111111111/secrets":
            return secret_resp
        return result_resp

    client.post.side_effect = _post

    with patch("executor.runner.execute_write_file", return_value={"success": True}) as mock_wf:
        await process_command(client, config, cmd)

    mock_wf.assert_called_once_with("/opt/logxal-apps/myapp/.env.logxal.abc123", "API_KEY=real_secret_value_123\n")


@pytest.mark.asyncio
async def test_poller_reports_failure_if_secret_fetch_fails():
    cmd_payload = json.dumps({"type": "deploy_job", "action": "build_and_cutover", "app_name": "myapp", "secret_ref": True})
    cmd = {
        "command_id": "22222222-2222-2222-2222-222222222222",
        "command_text": cmd_payload,
        "approval_token": "tok-abc",
    }
    config = SimpleNamespace(command_whitelist=[])
    client = AsyncMock()
    reported_results = []

    async def _post(url, **kwargs):
        if url == "/agent/command/claim":
            r = MagicMock(status_code=200)
            r.json.return_value = {"status": "claimed", "lease_token": None}
            return r
        if url.endswith("/secrets"):
            r = MagicMock(status_code=404)
            return r
        if url == "/agent/command/result":
            reported_results.append(kwargs.get("json"))
            return MagicMock(status_code=200)
        return MagicMock(status_code=200)

    client.post.side_effect = _post
    await process_command(client, config, cmd)

    assert len(reported_results) == 1
    assert reported_results[0]["exit_code"] == 1
    assert "secrets" in reported_results[0]["stderr"].lower()


def test_restore_flow_uses_non_shell_curl_and_stdin(tmp_path, monkeypatch):
    monkeypatch.setattr(restore_mod, "ALLOWED_TMP_ARTIFACT_PREFIXES", (f"{tmp_path}/",))
    dump_in = tmp_path / "sample.sql"
    dump_in.write_text("-- sql dump\n")
    calls = []

    def _fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        if argv[0] == "curl":
            # Simulate writing downloaded encrypted file
            out_path = argv[argv.index("-o") + 1]
            with open(out_path, "wb") as fh:
                fh.write(b"cipher")
        return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

    def _fake_decrypt(src, dst, key):
        with open(dst, "wb") as fh:
            fh.write(b"SELECT 1;\n")

    with patch.object(restore_mod.subprocess, "run", side_effect=_fake_run), \
         patch.object(restore_mod, "decrypt_file", side_effect=_fake_decrypt):
        with pytest.raises(SystemExit) as exc:
            restore_mod.run_restore_flow(
                restore_cmd=f"mysql prod_db < {dump_in}",
                decrypt_key="aa" * 32,
                download_url="https://s3.example.com/presigned",
                output_file=str(dump_in),
                db_uri="mysql://u:p@localhost/prod_db",
            )
    assert exc.value.code == 0
    assert calls[0][0][:3] == ["curl", "-fsS", "-o"]
    assert calls[0][1]["shell"] is False
    assert calls[1][0] == ["mysql", "prod_db"]
    assert calls[1][1]["shell"] is False
    assert calls[1][1]["env"]["DB_URI"] == "mysql://u:p@localhost/prod_db"


def test_op_scoped_exec_rejects_bad_askpass_syntax():
    script = os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "sudoers-ops", "op_scoped_exec.sh"
    )
    syntax = subprocess.run(["bash", "-n", script], capture_output=True, text=True)
    assert syntax.returncode == 0
    bad = subprocess.run(
        ["bash", script, "--askpass=/etc/passwd", "git", "status"],
        capture_output=True,
        text=True,
    )
    assert bad.returncode != 0
    assert "Invalid askpass" in bad.stderr
