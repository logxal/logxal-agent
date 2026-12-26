"""Regression tests for Phase 1 Agent Fixes (Docker timeout threshold, interactive psql sieve)."""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

from collectors import sieve, stack_health


def test_docker_timeout_does_not_fire_critical_when_systemd_active(monkeypatch):
    stack_health._DOCKER_CONSECUTIVE_TIMEOUTS = 0
    cfg = SimpleNamespace(
        monitored_processes=["docker"],
        service_identities=[{"service_type": "docker", "manager_type": "binary"}],
    )

    def fake_run(cmd, timeout_s=8):
        return 124, "", "timeout"

    monkeypatch.setattr(stack_health, "_run_cmd", fake_run)
    monkeypatch.setattr(stack_health, "resolve_docker_readonly_command", lambda sub: ["docker", *sub])
    monkeypatch.setattr(stack_health, "_systemctl_is_active", lambda unit, timeout_s=3: (True, "active"))

    # First two transient timeouts while docker.service is active must NOT emit an incident
    inc1, _ = stack_health.probe_stack_health(cfg, include_slow_probes=True)
    inc2, _ = stack_health.probe_stack_health(cfg, include_slow_probes=True)
    assert inc1 == []
    assert inc2 == []

    # 3rd consecutive timeout emits warning (not critical)
    inc3, _ = stack_health.probe_stack_health(cfg, include_slow_probes=True)
    assert len(inc3) == 1
    assert inc3[0]["type"] == "docker_daemon_unavailable"
    assert inc3[0]["severity"] == "warning"

    # Reset on real inactive service -> fires critical immediately
    stack_health._DOCKER_CONSECUTIVE_TIMEOUTS = 0
    monkeypatch.setattr(stack_health, "_systemctl_is_active", lambda unit, timeout_s=3: (False, "inactive"))
    inc_down, _ = stack_health.probe_stack_health(cfg, include_slow_probes=True)
    assert len(inc_down) == 1
    assert inc_down[0]["severity"] == "critical"
    stack_health._DOCKER_CONSECUTIVE_TIMEOUTS = 0


def test_sieve_ignores_interactive_psql_typos_but_keeps_app_db_errors():
    now = datetime.now(timezone.utc)
    interactive = "2026-12-24 04:17:00 CET [1234] postgres@postgres ERROR:  column \"exit_code\" does not exist\n"
    res_ign = sieve.run_sieve(interactive, "/var/log/postgresql/postgresql-16-main.log", now)
    assert res_ign.has_signal is False

    app_err = "2026-12-23 22:19:47 CET [2239566] logxal@logxal ERROR:  there is no unique or exclusion constraint matching the ON CONFLICT specification\n"
    res_app = sieve.run_sieve(app_err, "/var/log/postgresql/postgresql-16-main.log", now)
    assert res_app.has_signal is True
