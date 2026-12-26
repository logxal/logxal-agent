"""
Phase 5 Agent Tests — Backup Executor True SHA-256 & Temp File Cleanup
"""

from __future__ import annotations

import json
import os
from unittest.mock import MagicMock, patch

import pytest

from executor import backup as backup_exec


def test_backup_executor_emits_true_sha256_and_cleans_temp_files(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(backup_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (f"{tmp_path}/",))
    dump_path = tmp_path / "test.dump"
    key_hex = "11" * 32

    def fake_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        if cmd[0] == "fake-dump":
            dump_path.write_bytes(b"-- SQL dump payload\nSELECT 1;\n")
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[0] == "curl":
            # Verify encrypted file exists and is 0600 during upload
            enc_path = f"{dump_path}.enc"
            assert os.path.exists(enc_path)
            assert (os.stat(enc_path).st_mode & 0o777) == 0o600
            return MagicMock(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch.object(backup_exec.subprocess, "run", side_effect=fake_run):
        with pytest.raises(SystemExit) as exc:
            backup_exec.run_backup_flow(
                dump_cmd="fake-dump --out test",
                encrypt_key=key_hex,
                upload_url="https://s3.example.com/presigned",
                output_file=str(dump_path),
            )
    assert exc.value.code == 0

    captured = capsys.readouterr().out
    marker_lines = [ln for ln in captured.splitlines() if ln.startswith("LOGXAL_BACKUP_RESULT=")]
    assert len(marker_lines) == 1
    meta = json.loads(marker_lines[0].split("=", 1)[1])
    assert len(meta["checksum_sha256"]) == 64
    assert meta["size_bytes"] > 0

    # Both plaintext dump and encrypted file MUST be deleted in finally
    assert not dump_path.exists()
    assert not (tmp_path / "test.dump.enc").exists()


def test_backup_executor_chunked_sha256_matches_large_multiblock_payload(tmp_path, capsys, monkeypatch):
    import hashlib

    monkeypatch.setattr(backup_exec, "ALLOWED_TMP_ARTIFACT_PREFIXES", (f"{tmp_path}/",))
    dump_path = tmp_path / "large.dump"
    key_hex = "22" * 32
    observed_sha: list[str] = []
    observed_size: list[int] = []

    def fake_run(cmd, **kwargs):
        if cmd[0] == "fake-dump":
            dump_path.write_bytes(b"ROWDATA;" * 25000)  # ~200KB > 64KB chunk size
            return MagicMock(returncode=0, stdout="", stderr="")
        if cmd[0] == "curl":
            enc_path = f"{dump_path}.enc"
            raw = open(enc_path, "rb").read()
            observed_sha.append(hashlib.sha256(raw).hexdigest())
            observed_size.append(len(raw))
            return MagicMock(returncode=0, stdout="", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with patch.object(backup_exec.subprocess, "run", side_effect=fake_run):
        with pytest.raises(SystemExit) as exc:
            backup_exec.run_backup_flow(
                dump_cmd="fake-dump --out large",
                encrypt_key=key_hex,
                upload_url="https://s3.example.com/presigned",
                output_file=str(dump_path),
            )
    assert exc.value.code == 0
    captured = capsys.readouterr().out
    marker_lines = [ln for ln in captured.splitlines() if ln.startswith("LOGXAL_BACKUP_RESULT=")]
    meta = json.loads(marker_lines[-1].split("=", 1)[1])
    assert meta["checksum_sha256"] == observed_sha[0]
    assert meta["size_bytes"] == observed_size[0]
    assert not dump_path.exists()
    assert not (tmp_path / "large.dump.enc").exists()
