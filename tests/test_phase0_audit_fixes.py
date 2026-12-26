"""Regression tests for Phase 0 audit fixes (AG-03, AG-02, AG-11, AG-05)."""

from __future__ import annotations

import importlib.util
import os
import subprocess
from pathlib import Path

import pytest

AGENT_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = AGENT_DIR.parent
SUDOERS_OPS = AGENT_DIR / "sudoers-ops"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# AG-03: _safe_fs.py op_rm TypeError fix
# ---------------------------------------------------------------------------

def test_ag03_safe_fs_op_rm_handles_file_dir_and_symlinks(tmp_path, monkeypatch):
    safe_fs = _load_module("_safe_fs_ag03", SUDOERS_OPS / "_safe_fs.py")
    managed_root = tmp_path / "opt" / "logxal-apps"
    managed_root.mkdir(parents=True)
    real_root = os.path.realpath(str(managed_root))
    monkeypatch.setattr(safe_fs, "MANAGED_ROOTS", (real_root,))
    monkeypatch.setattr(
        safe_fs,
        "_open_root_fd",
        lambda root, create_root=False: os.open(
            root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        ),
    )

    # 1. Remove nested regular file (previously crashed with TypeError in posixpath.join)
    nested = Path(real_root) / "demo" / "sub"
    nested.mkdir(parents=True)
    f = nested / "app.conf"
    f.write_text("hello", encoding="utf-8")
    assert safe_fs.op_rm([str(f)]) == 0
    assert not f.exists()

    # 2. Remove valid confined symlink inside managed root
    target = nested / "real.conf"
    target.write_text("ok", encoding="utf-8")
    good_link = nested / "enabled.conf"
    good_link.symlink_to(str(target))
    assert safe_fs.op_rm([str(good_link)]) == 0
    assert not good_link.exists()
    assert target.exists()

    # 3. Refuse symlink pointing outside managed root
    bad_link = nested / "evil.conf"
    bad_link.symlink_to("/etc/hosts")
    with pytest.raises(safe_fs.SafeFsError, match="outside allowed directories"):
        safe_fs.op_rm([str(bad_link)])
    assert bad_link.is_symlink()
    bad_link.unlink()

    # 4. Recursive removal of directory tree
    assert safe_fs.op_rm(["-rf", str(Path(real_root) / "demo")]) == 0
    assert not (Path(real_root) / "demo").exists()


# ---------------------------------------------------------------------------
# AG-02: Compose YAML policy validator + op_docker_deploy.sh hardening
# ---------------------------------------------------------------------------

def test_ag02_validate_compose_allows_safe_manifest(tmp_path):
    validator = _load_module("_validate_compose_ok", SUDOERS_OPS / "_validate_compose.py")
    root = tmp_path / "logxal-apps"
    app_dir = root / "myapp"
    data_dir = app_dir / "data"
    data_dir.mkdir(parents=True)
    (app_dir / ".env").write_text("PORT=8080\n", encoding="utf-8")
    compose = app_dir / "docker-compose.yml"
    compose.write_text(
        """
services:
  web:
    image: nginx:alpine
    ports:
      - "8080:80"
    env_file:
      - .env
    volumes:
      - ./data:/usr/share/nginx/html:ro
      - app_cache:/var/cache/nginx
volumes:
  app_cache:
""",
        encoding="utf-8",
    )
    resolved = validator.validate_compose_file(str(compose), managed_roots=(str(root),))
    assert resolved == os.path.realpath(str(compose))


@pytest.mark.parametrize(
    "yaml_body,expected_substr",
    [
        ("services:\n  a:\n    image: alpine\n    privileged: true\n", "privileged"),
        ("services:\n  a:\n    image: alpine\n    network_mode: host\n", "network_mode"),
        ("services:\n  a:\n    image: alpine\n    network_mode: container:rootbox\n", "network_mode"),
        ("services:\n  a:\n    image: alpine\n    pid: host\n", "pid"),
        ("services:\n  a:\n    image: alpine\n    ipc: host\n", "ipc"),
        ("services:\n  a:\n    image: alpine\n    uts: host\n", "uts"),
        ("services:\n  a:\n    image: alpine\n    userns_mode: host\n", "userns_mode"),
        ("services:\n  a:\n    image: alpine\n    cgroup: host\n", "cgroup"),
        ("services:\n  a:\n    image: alpine\n    cap_add: [SYS_ADMIN]\n", "cap_add"),
        ("services:\n  a:\n    image: alpine\n    devices: [/dev/sda:/dev/sda]\n", "devices"),
        ("services:\n  a:\n    image: alpine\n    security_opt: [apparmor=unconfined]\n", "security_opt"),
        ("services:\n  a:\n    image: alpine\n    sysctls:\n      net.ipv4.ip_forward: 1\n", "sysctls"),
        ("services:\n  a:\n    image: alpine\n    volumes_from: [other]\n", "volumes_from"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - /:/host\n", "escapes managed"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", "docker.sock"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - ./data:/data:rshared\n", "propagation"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - type: bind\n        source: /etc\n        target: /mnt\n", "escapes managed"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - type: bind\n        source: ./data\n        target: /mnt\n        bind:\n          propagation: shared\n", "propagation"),
        ("services:\n  a:\n    image: alpine\n    volumes:\n      - ${HOST_ROOT}:/mnt\n", "interpolation"),
        ("services:\n  a:\n    build:\n      context: .\n      privileged: true\n", "build.privileged"),
        ("services:\n  a:\n    build:\n      context: .\n      network: host\n", "build.network"),
        ("services:\n  a:\n    build:\n      context: /etc\n", "escapes managed"),
        ("services:\n  a:\n    image: alpine\n    env_file:\n      - /etc/shadow\n", "escapes managed"),
        ("services:\n  a:\n    image: alpine\nvolumes:\n  sneaky:\n    driver_opts:\n      type: none\n      o: bind\n      device: /etc\n", "escapes managed"),
        ("services:\n  a:\n    image: alpine\nsecrets:\n  host_key:\n    file: /etc/shadow\n", "escapes managed"),
        ("include:\n  - /etc/evil-compose.yml\nservices:\n  a:\n    image: alpine\n", "escapes managed"),
    ],
)
def test_ag02_validate_compose_blocks_escape_vectors(tmp_path, yaml_body, expected_substr):
    validator = _load_module("_validate_compose_bad", SUDOERS_OPS / "_validate_compose.py")
    root = tmp_path / "logxal-apps"
    app_dir = root / "evilapp"
    (app_dir / "data").mkdir(parents=True)
    compose = app_dir / "compose.yml"
    compose.write_text(yaml_body, encoding="utf-8")

    with pytest.raises(validator.ComposeValidationError) as exc_info:
        validator.validate_compose_file(str(compose), managed_roots=(str(root),))
    assert expected_substr in str(exc_info.value).lower()


def test_ag02_validate_compose_blocks_symlink_bind_escape(tmp_path):
    validator = _load_module("_validate_compose_sym", SUDOERS_OPS / "_validate_compose.py")
    root = tmp_path / "logxal-apps"
    app_dir = root / "symapp"
    app_dir.mkdir(parents=True)
    escape_link = app_dir / "escape"
    escape_link.symlink_to("/etc")
    compose = app_dir / "compose.yml"
    compose.write_text(
        "services:\n  a:\n    image: alpine\n    volumes:\n      - ./escape:/mnt\n",
        encoding="utf-8",
    )
    with pytest.raises(validator.ComposeValidationError, match="escapes managed"):
        validator.validate_compose_file(str(compose), managed_roots=(str(root),))


@pytest.mark.parametrize(
    "argv",
    [
        ["run", "--network=container:rootbox", "alpine"],
        ["run", "--network", "container:rootbox", "alpine"],
        ["run", "--net=container:rootbox", "alpine"],
        ["buildx", "build", "--allow", "network.host", "/opt/logxal-apps/demo"],
        ["buildx", "build", "--allow=security.insecure", "/opt/logxal-apps/demo"],
        ["run", "-v", "/opt/logxal-apps/demo/data:/data:rshared", "alpine"],
        ["run", "-v", "/opt/logxal-apps/demo/data:/data:ro,shared", "alpine"],
        ["compose", "-f", "compose.yml", "up", "-d"],
        ["compose", "--file=compose.yml", "up", "-d"],
    ],
)
def test_ag02_op_docker_deploy_blocks_new_escape_flags_and_relative_compose(tmp_path, argv):
    wrapper = SUDOERS_OPS / "op_docker_deploy.sh"
    # Create an escaped compose.yml in tmp_path (outside /opt/logxal-apps)
    (tmp_path / "compose.yml").write_text("services:\n  a:\n    image: alpine\n", encoding="utf-8")
    proc = subprocess.run(
        ["bash", str(wrapper), *argv],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0, f"op_docker_deploy.sh unexpectedly allowed {argv}: {proc.stdout} {proc.stderr}"


# ---------------------------------------------------------------------------
# AG-11: op_systemctl_restart.sh hardening
# ---------------------------------------------------------------------------

def test_ag11_op_systemctl_restart_ignores_writable_cache_and_blocks_critical_units():
    wrapper = SUDOERS_OPS / "op_systemctl_restart.sh"
    src = wrapper.read_text(encoding="utf-8")

    # Never load or open /var/lib/logxal/config_cache.json
    non_comment_lines = [line for line in src.splitlines() if not line.lstrip().startswith("#")]
    assert "/var/lib/logxal/config_cache.json" not in "\n".join(non_comment_lines)
    assert "/etc/logxal/service_allowlist.json" in src

    for critical_unit in (
        "sshd",
        "firewalld",
        "systemd-resolved",
        "systemd-logind",
        "systemd-udevd",
        "dbus",
        "polkit",
        "auditd",
        "rsyslog",
        "cron",
        "atd",
        "getty@tty1",
        "untrusted-custom-unit",
    ):
        proc = subprocess.run(
            ["bash", str(wrapper), critical_unit],
            capture_output=True,
            text=True,
        )
        assert proc.returncode != 0, f"op_systemctl_restart.sh unexpectedly allowed {critical_unit}"


# ---------------------------------------------------------------------------
# AG-05: Root ownership unification & update.sh hardening
# ---------------------------------------------------------------------------

def test_ag05_deploy_and_agent_scripts_enforce_root_ownership_and_hardening():
    install_sh = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    update_sh = (AGENT_DIR / "update.sh").read_text(encoding="utf-8")

    # Agent scripts must chmod 755 _validate_compose.py
    for name, content in (
        ("logxal-agent/install.sh", install_sh),
        ("logxal-agent/update.sh", update_sh),
    ):
        assert "_validate_compose.py" in content, f"{name} missing _validate_compose.py hardening"

    install_vps_path = REPO_ROOT / "deploy" / "install-vps.sh"
    update_vps_path = REPO_ROOT / "deploy" / "update-vps.sh"
    if install_vps_path.is_file() and update_vps_path.is_file():
        install_vps = install_vps_path.read_text(encoding="utf-8")
        update_vps = update_vps_path.read_text(encoding="utf-8")

        for name, content in (
            ("deploy/install-vps.sh", install_vps),
            ("deploy/update-vps.sh", update_vps),
        ):
            assert "_validate_compose.py" in content, f"{name} missing _validate_compose.py hardening"

        # Deploy scripts must NOT chown logxal-agent to logxal or build its venv as logxal
        assert 'sudo -u logxal bash -c "cd $REPO_DIR/logxal-agent' not in install_vps
        assert 'chown -R logxal:logxal "$DEST_DIR/logxal-agent"' not in update_vps
        assert 'chown -R "$SERVICE_USER:$SERVICE_USER" "$DEST_DIR/logxal-agent"' not in update_vps
        assert 'sudo -u logxal bash -c "cd $DEST_DIR/logxal-agent' not in update_vps
        assert 'chown -R root:root "$agent_dir"' in update_vps
        assert 'chmod -R go-w,a+rX "$agent_dir"' in update_vps
        assert '! -name \'logxal-agent\'' in update_vps
        assert 'visudo -c -f "$_TMP_SUDOERS"' in update_vps

    # Agent updater must enforce flock, monotonic semver downgrade block, --require-hashes, fail-closed visudo
    assert "flock -n 9" in update_sh
    assert "Refusing version downgrade" in update_sh
    assert "--require-hashes" in update_sh
    assert 'visudo -c -f "$TMP_SUDOERS"' in update_sh
    assert 'chmod -R go-w,a+rX "${INSTALL_DIR}"' in update_sh
