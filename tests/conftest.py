"""Shared pytest fixtures for Logxal Agent tests."""

from __future__ import annotations

import pytest

from collectors import app_impact, processes, security_runtime, stack_health
from executor import deploy_runner, poller, runner
from reporters import heartbeat, incidents
from utils import docker_helper, net_socket_reader, restart_grace, spool


@pytest.fixture(autouse=True)
def _isolated_agent_globals(tmp_path, monkeypatch):
    """Isolate all agent singletons and module-level caches per test to prevent cross-test leaks."""
    journal = spool.CommandExecutionJournal(db_path=str(tmp_path / "cmd_journal.db"))
    inc_spool = spool.IncidentSpool(db_path=str(tmp_path / "incident_spool.db"))

    monkeypatch.setattr(spool, "command_journal", journal)
    monkeypatch.setattr(poller, "command_journal", journal)
    monkeypatch.setattr(spool, "spool", inc_spool)
    monkeypatch.setattr(incidents, "spool", inc_spool)

    monkeypatch.setattr(restart_grace, "_last_restart_monotonic", None)
    monkeypatch.setattr(restart_grace, "_last_restart_command", None)
    monkeypatch.setattr(restart_grace, "_last_pkg_check_monotonic", 0.0)
    monkeypatch.setattr(restart_grace, "_last_pkg_check_active", False)
    restart_grace._recent_unit_restarts.clear()
    restart_grace.reset_host_context_cache()

    monkeypatch.setattr(stack_health, "_PERMISSION_DENIED_COOLDOWNS", {})
    monkeypatch.setattr(processes, "_DOCKER_PERMISSION_DENIED_LAST", None)
    monkeypatch.setattr(processes, "_LAST_DOCKER_QUERY_OK", True)
    monkeypatch.setattr(processes, "_DOCKER_PERMISSION_DENIED_ACTIVE", False)
    monkeypatch.setattr(security_runtime, "_LATEST_RUNTIME_COVERAGE", None)

    docker_helper.reset_docker_helper_cache()
    processes.reset_docker_ps_cache()
    net_socket_reader.reset_net_pid_cache()
    security_runtime.reset_http_traffic_stats()
    app_impact.reset_default_drain_miner()
    monkeypatch.setattr(heartbeat, "_cached_public_ip", None)
    monkeypatch.setattr(heartbeat, "_ip_cache_time", 0.0)
    monkeypatch.setattr(heartbeat, "_ip_cache_failed", False)
    monkeypatch.setattr(runner, "_CAN_USE_SYSTEMD_RUN", False)
    monkeypatch.setattr(runner, "_SYSTEMD_RUN_PATH", None)
    monkeypatch.setattr(deploy_runner, "_DEPLOY_DOCKER_WRAPPER_PREFIX", [])
    monkeypatch.setattr(deploy_runner, "_DEPLOY_SCOPED_EXEC_PREFIX", [])

    yield journal
    docker_helper.reset_docker_helper_cache()
