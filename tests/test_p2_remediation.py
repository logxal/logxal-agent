"""Regression tests for Phase 3 P2-1..P2-3 remediation items."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

AGENT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(AGENT_DIR))

from collectors import processes, service_detector, stack_health, system  # noqa: E402


# ---------------------------------------------------------------------------
# P2-1: Collector false-positive / false-negative fixes
# ---------------------------------------------------------------------------


def test_p2_1_system_metrics_keeps_read_only_root_and_flags_it(monkeypatch):
    parts = [
        SimpleNamespace(mountpoint="/", fstype="ext4", opts="ro,relatime"),
        SimpleNamespace(mountpoint="/mnt/iso", fstype="ext4", opts="ro,nosuid"),
    ]
    monkeypatch.setattr(system.psutil, "cpu_percent", lambda interval=None: 12.0)
    monkeypatch.setattr(system.psutil, "virtual_memory", lambda: SimpleNamespace(percent=40.0))
    monkeypatch.setattr(system.psutil, "swap_memory", lambda: SimpleNamespace(percent=0.0))
    monkeypatch.setattr(system.psutil, "disk_partitions", lambda all=False: parts)
    monkeypatch.setattr(
        system.psutil,
        "disk_usage",
        lambda m: SimpleNamespace(total=100, percent=75.0, free=20 * (1024 ** 3)),
    )
    monkeypatch.setattr(system.os, "getloadavg", lambda: (0.1, 0.2, 0.3))
    monkeypatch.setattr(system.psutil, "net_io_counters", lambda: None)
    monkeypatch.setattr(system, "_read_superblock_ro_map", lambda: None)

    metrics = system.collect_metrics()
    assert metrics["disk"] == [
        {"mountpoint": "/", "pct": 75.0, "free_gb": 20.0, "read_only": True},
    ]


def test_p2_1_stack_health_nginx_missing_apache_perm_and_ufw_wrapper(monkeypatch):
    monkeypatch.setattr(stack_health.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        stack_health.os.path,
        "isfile",
        lambda p: p == "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh",
    )

    # 1. nginx missing (FileNotFoundError -> 127) must NOT emit nginx_bad_config;
    #    apache permission denied must emit monitoring_permission_denied;
    #    ufw inactive via op_ufw.sh status must emit ufw_inactive.
    recorded_cmds: list[list[str]] = []

    def fake_run(cmd, *_a, **_kw):
        recorded_cmds.append(cmd)
        if cmd[:2] == ["nginx", "-t"]:
            raise FileNotFoundError()
        if cmd[0] in ("apachectl", "apache2ctl", "httpd") or (
            len(cmd) >= 3 and cmd[:2] == ["sudo", "-n"] and ("apache" in " ".join(cmd) or "httpd" in " ".join(cmd))
        ):
            return SimpleNamespace(returncode=1, stdout="", stderr="Permission denied: /etc/apache2/ssl/key.pem")
        if cmd[:4] == ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh", "status"]:
            return SimpleNamespace(returncode=0, stdout="Status: inactive\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(stack_health.subprocess, "run", fake_run)
    cfg = SimpleNamespace(monitored_processes=["nginx", "apache2", "ufw"], service_identities=[])
    incidents = stack_health.check_stack_health(cfg)

    types = {inc["type"] for inc in incidents}
    assert "nginx_bad_config" not in types
    assert "apache_bad_config" not in types
    assert "monitoring_permission_denied" in types
    assert "ufw_inactive" in types
    assert ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh", "status"] in recorded_cmds

    # 2. When op_ufw.sh reports Status: active -> zero ufw_inactive incident
    def fake_run_active(cmd, *_a, **_kw):
        if cmd[:4] == ["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh", "status"]:
            return SimpleNamespace(returncode=0, stdout="Status: active\n", stderr="")
        raise FileNotFoundError()

    monkeypatch.setattr(stack_health.subprocess, "run", fake_run_active)
    incidents_ok = stack_health.check_stack_health(
        SimpleNamespace(monitored_processes=["ufw"], service_identities=[])
    )
    assert not any(inc["type"] == "ufw_inactive" for inc in incidents_ok)


def test_p2_1_mariadb_alias_and_service_detector_firewall(monkeypatch):
    assert "mariadbd" in processes._PROCESS_ALIASES["mysql"]
    assert "mariadbd" in processes._PROCESS_ALIASES["mysqld"]
    assert "mariadb" in processes._PROCESS_ALIASES
    assert "mariadbd" in processes._PROCESS_ALIASES["mariadb"]

    fake_proc = SimpleNamespace(info={"name": "mariadbd", "cmdline": ["/usr/sbin/mariadbd"]})
    monkeypatch.setattr(processes.psutil, "process_iter", lambda *_a, **_kw: [fake_proc])

    incidents = processes.check_processes(["mariadb", "mysql", "mysqld", "missing-svc"])
    down_names = {inc["process_name"] for inc in incidents}
    assert down_names == {"missing-svc"}

    # _detect_firewall uses op_ufw.sh non-root and avoids "inactive" matching "active"
    monkeypatch.setattr(service_detector.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        service_detector.os.path,
        "isfile",
        lambda p: p == "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh",
    )

    seen_cmds: list[list[str]] = []

    def fake_fw_inactive(cmd, *_a, **_kw):
        seen_cmds.append(cmd)
        return SimpleNamespace(returncode=0, stdout="Status: inactive\n", stderr="")

    monkeypatch.setattr(service_detector.subprocess, "run", fake_fw_inactive)
    fw_res = service_detector._detect_firewall()
    assert seen_cmds == [["sudo", "-n", "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh", "status"]]
    assert fw_res == {
        "firewall": {
            "detected": True,
            "type": "ufw",
            "service_type": "firewall",
            "manager_type": "ufw",
            "active": False,
        }
    }

    monkeypatch.setattr(
        service_detector.subprocess,
        "run",
        lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout="Status: active\n", stderr=""),
    )
    assert service_detector._detect_firewall() == {
        "firewall": {
            "detected": True,
            "type": "ufw",
            "service_type": "firewall",
            "manager_type": "ufw",
            "active": True,
        }
    }

    monkeypatch.setattr(service_detector.shutil, "which", lambda c: "/usr/bin/systemctl" if c == "systemctl" else None)

    def fake_fw_exit_120(cmd, *_a, **_kw):
        if "op_ufw.sh" in str(cmd):
            return SimpleNamespace(returncode=120, stdout="", stderr="timed out")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(service_detector.subprocess, "run", fake_fw_exit_120)
    # AG-30: timeout must return indeterminate {} instead of falling back to systemctl is-active ufw
    assert service_detector._detect_firewall() == {}


# ---------------------------------------------------------------------------
# P2-2: Installer/uninstaller & op_ufw python path fixes
# ---------------------------------------------------------------------------


def test_p2_2_installer_uninstaller_and_op_ufw_hardening():
    install_text = (AGENT_DIR / "install.sh").read_text(encoding="utf-8")
    assert "DOCKER_REPO_DISTRO" in install_text
    assert 'almalinux|rocky|centos)' in install_text
    assert 'DOCKER_REPO_DISTRO="centos"' in install_text
    assert "https://download.docker.com/linux/${DOCKER_REPO_DISTRO}/docker-ce.repo" in install_text
    assert "ProtectSystem=strict" in install_text

    uninstall_text = (AGENT_DIR / "uninstall.sh").read_text(encoding="utf-8")
    assert '-H "Authorization: Bearer' not in uninstall_text
    assert "-K -" in uninstall_text
    assert "--max-time 10" in uninstall_text
    assert "--connect-timeout 5" in uninstall_text
    assert "/usr/local/bin/logxal-agent" in uninstall_text
    assert "/var/run/logxal" in uninstall_text

    ufw_text = (AGENT_DIR / "sudoers-ops" / "op_ufw.sh").read_text(encoding="utf-8")
    assert "/opt/logxal/logxal-agent/venv/bin/python3" in ufw_text
    assert "/opt/logxal/logxal-agent/.venv/bin/python3" not in ufw_text


# ---------------------------------------------------------------------------
# P2-3: Documentation accuracy
# ---------------------------------------------------------------------------


def test_p2_3_docs_match_wrapper_inventory_python_compat_and_boundaries():
    wrapper_count = len(list((AGENT_DIR / "sudoers-ops").glob("op_*.sh")))
    assert wrapper_count == 31

    readme = (AGENT_DIR / "README.md").read_text(encoding="utf-8")
    security = (AGENT_DIR / "SECURITY.md").read_text(encoding="utf-8")

    for doc in (readme, security):
        assert "31" in doc
        assert "28 zero-wildcard" not in doc
        assert "28 `op_*.sh`" not in doc
        assert "op_contain_proc.sh" in doc
        assert "SecurityRuntimeMonitor" in doc

    assert "3.10+" in readme
    assert "hidepid" in readme or "CAP_SYS_PTRACE" in readme
    assert "hidepid" in security or "CAP_SYS_PTRACE" in security
