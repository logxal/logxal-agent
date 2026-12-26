"""Phase 1 High-severity agent sudoers remediation tests (LOGXAL-062, LOGXAL-064, LOGXAL-066)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

SUDOERS_DIR = Path(__file__).resolve().parent.parent / "sudoers-ops"


def _env_with_stub_docker(tmp_path: Path) -> dict[str, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub_docker = bin_dir / "docker"
    stub_docker.write_text("#!/usr/bin/env bash\necho STUB_DOCKER_INVOKED\nexit 0\n", encoding="utf-8")
    stub_docker.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    return env


# ---------------------------------------------------------------------------
# LOGXAL-062: op_docker_deploy.sh closes glued -f and relative build context
# ---------------------------------------------------------------------------
def test_logxal_062_rejects_glued_f_outside_managed_dirs(tmp_path):
    script = SUDOERS_DIR / "op_docker_deploy.sh"
    res = subprocess.run(
        ["bash", str(script), "compose", "-f/etc/passwd", "config"],
        cwd=str(tmp_path),
        env=_env_with_stub_docker(tmp_path),
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "STUB_DOCKER_INVOKED" not in res.stdout
    assert "outside managed" in res.stderr.lower() or "forbidden" in res.stderr.lower()


def test_logxal_062_rejects_glued_f_in_docker_build(tmp_path):
    script = SUDOERS_DIR / "op_docker_deploy.sh"
    res = subprocess.run(
        ["bash", str(script), "build", "-f/etc/passwd", "/opt/logxal/apps/demo"],
        cwd=str(tmp_path),
        env=_env_with_stub_docker(tmp_path),
        capture_output=True,
        text=True,
    )
    assert res.returncode != 0
    assert "STUB_DOCKER_INVOKED" not in res.stdout
    assert "outside managed" in res.stderr.lower() or "forbidden" in res.stderr.lower()


def test_logxal_062_rejects_relative_build_context_outside_managed_dirs(tmp_path):
    script = SUDOERS_DIR / "op_docker_deploy.sh"
    env = _env_with_stub_docker(tmp_path)
    for cmd in (
        ["bash", str(script), "build", "."],
        ["bash", str(script), "build", "-t", "myimg:latest", "./sub"],
        ["bash", str(script), "buildx", "build", "."],
    ):
        res = subprocess.run(cmd, cwd=str(tmp_path), env=env, capture_output=True, text=True)
        assert res.returncode != 0, f"Expected failure for {cmd}, got rc=0"
        assert "STUB_DOCKER_INVOKED" not in res.stdout
        assert "outside managed" in res.stderr.lower() or "forbidden" in res.stderr.lower()


# ---------------------------------------------------------------------------
# LOGXAL-064: op_backup_ops.sh parses MySQL URI into 0600 defaults-extra-file
# ---------------------------------------------------------------------------
def test_logxal_064_mysql_uri_uses_defaults_extra_file_not_raw_uri():
    script_text = (SUDOERS_DIR / "op_backup_ops.sh").read_text(encoding="utf-8")
    mysql_section = script_text[script_text.index("dump-mysql)"):script_text.index("dump-sqlite)")]
    assert "--defaults-extra-file=" in mysql_section
    assert 'mysqldump --single-transaction "$DB_URI"' not in mysql_section
    assert 'mysql "$DB_URI"' not in mysql_section
    assert "-e DB_URI" not in mysql_section


def test_logxal_064_mysql_uri_parser_writes_0600_cnf(tmp_path):
    """Exercise the exact MySQL URI -> .cnf parser logic against special characters."""
    cnf_path = tmp_path / "test.cnf"
    uri = "mysql://app_user:p%40ss%22word@db.internal:3307/prod_db"
    env = os.environ.copy()
    env["DB_URI"] = uri
    env["MYSQL_CNF"] = str(cnf_path)

    # Extract the first python3 heredoc from dump-mysql in op_backup_ops.sh and run it
    script_text = (SUDOERS_DIR / "op_backup_ops.sh").read_text(encoding="utf-8")
    marker = "python3 - <<'PY'\n"
    start = script_text.index(marker) + len(marker)
    end = script_text.index("\nPY\n", start)
    py_code = script_text[start:end]

    res = subprocess.run(["python3", "-c", py_code], env=env, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "prod_db"
    assert cnf_path.exists()
    mode = stat.S_IMODE(cnf_path.stat().st_mode)
    assert mode == 0o600
    cnf_content = cnf_path.read_text(encoding="utf-8")
    assert "[client]" in cnf_content
    assert 'host="db.internal"' in cnf_content
    assert "port=3307" in cnf_content
    assert 'user="app_user"' in cnf_content
    assert 'password="p@ss\\"word"' in cnf_content


# ---------------------------------------------------------------------------
# LOGXAL-066: op_uninstall_cleanup.sh has systemd-run scope guard & token.env wipe
# ---------------------------------------------------------------------------
def test_logxal_066_uninstall_cleanup_scope_guard_and_token_wipe():
    script_text = (SUDOERS_DIR / "op_uninstall_cleanup.sh").read_text(encoding="utf-8")
    assert "LOGXAL_IN_SCOPE" in script_text
    assert "systemd-run" in script_text
    assert r"logxal-agent\.service" in script_text
    assert '_wipe_regular_file "/var/lib/logxal/token.env"' in script_text
