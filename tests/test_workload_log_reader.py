"""Tests for bounded journald and Docker container stderr workload log ingestion."""

from __future__ import annotations

import asyncio
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from collectors.logs import LogErrorPipeline
from utils.workload_log_reader import (
    DISABLED_TARGET_COOLDOWN_TICKS,
    MAX_CONTAINERS_PER_TICK,
    MAX_UNITS_PER_TICK,
    WorkloadLogReader,
)


AGENT_ROOT = Path(__file__).resolve().parents[1]
OP_DOCKER_READONLY = AGENT_ROOT / "sudoers-ops" / "op_docker_readonly.sh"


def _make_fake_docker_bin(tmp_path: Path) -> Path:
    bin_path = tmp_path / "docker"
    bin_path.write_text("#!/usr/bin/env bash\nprintf 'FAKE_DOCKER:%s\\n' \"$*\"\n", encoding="utf-8")
    bin_path.chmod(0o755)
    return bin_path


def test_op_docker_readonly_logs_since_validation_and_injection_rejection(tmp_path):
    """Valid `logs --since <ts> --tail <1..100> <container>` succeeds; invalid args fail closed."""
    fake_docker = _make_fake_docker_bin(tmp_path)
    env = dict(os.environ)
    env["LOGXAL_TEST_DOCKER_BIN"] = str(fake_docker)

    ok_res = subprocess.run(
        ["bash", str(OP_DOCKER_READONLY), "logs", "--since", "1700000000", "--tail", "50", "my-app_1.prod"],
        capture_output=True,
        text=True,
        env=env,
        timeout=5,
    )
    assert ok_res.returncode == 0
    assert "FAKE_DOCKER:logs --since 1700000000 --tail 50 my-app_1.prod" in ok_res.stdout

    invalid_cases = [
        ["logs", "--since", "1700000000", "--tail", "500", "my-app"],
        ["logs", "--since", "1700000000", "--tail", "0", "my-app"],
        ["logs", "--since", "not-a-ts", "--tail", "50", "my-app"],
        ["logs", "--since", "1700000000", "--tail", "50", "../foo"],
        ["logs", "--since", "1700000000", "--tail", "50", "app;id"],
        ["logs", "--since", "123", "--tail", "20", "app"],
        ["exec", "-it", "my-app", "sh"],
    ]
    for bad_args in invalid_cases:
        bad_res = subprocess.run(
            ["bash", str(OP_DOCKER_READONLY), *bad_args],
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
        )
        assert bad_res.returncode != 0, f"Expected non-zero exit for {bad_args}"


def test_workload_log_reader_prime_overlap_skip_watched_and_caps(monkeypatch, tmp_path):
    """
    - First tick primes without emitting historical lines.
    - Second tick emits only new lines via _tail_overlap_delta() through LogErrorPipeline.
    - Systemd units with active flat log files watched by logs.py are skipped.
    - Hard cap of 8 systemd units / 8 Docker containers per tick is respected.
    - Repeatedly failing targets back off for 10 ticks.
    """
    wrapper = tmp_path / "op_docker_readonly.sh"
    wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    j_wrapper = tmp_path / "op_journalctl.sh"
    j_wrapper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    identities = []
    # Unit already watched via flat file -> MUST be skipped
    identities.append({
        "manager_type": "systemd",
        "service_name": "watched-api.service",
        "log_paths": ["/var/log/watched-api/error.log"],
    })
    # 10 journald-only units -> only first MAX_UNITS_PER_TICK (8) polled
    for i in range(10):
        identities.append({
            "manager_type": "systemd",
            "service_name": f"worker-{i}.service",
            "metadata": {"unit": f"worker-{i}.service"},
            "log_paths": [],
        })
    # 10 Docker containers -> only first MAX_CONTAINERS_PER_TICK (8) polled
    for i in range(10):
        identities.append({
            "manager_type": "docker",
            "service_name": f"container-{i}",
            "metadata": {"container_name": f"container-{i}"},
            "log_paths": [],
        })

    emitted: list[dict] = []
    pipeline = LogErrorPipeline(enqueue_fn=emitted.append)
    reader = WorkloadLogReader(
        pipeline=pipeline,
        watched_files_getter=lambda: {"/var/log/watched-api/error.log"},
        service_identities_getter=lambda: identities,
        docker_wrapper_path=str(wrapper),
        journalctl_wrapper_path=str(j_wrapper),
    )

    journal_calls: list[str] = []
    docker_calls: list[str] = []
    tick_phase = {"step": 1}

    def fake_subprocess_run(cmd, **kwargs):
        if cmd[0] == "journalctl":
            unit = cmd[-1]
            journal_calls.append(unit)
            if unit == "worker-9.service":
                return SimpleNamespace(returncode=1, stdout="", stderr="no entries")
            if tick_phase["step"] == 1:
                return SimpleNamespace(
                    returncode=0,
                    stdout="2026-12-25T10:00:00Z host worker[1]: ERROR historical startup failure req=old1\n",
                    stderr="",
                )
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "2026-12-25T10:00:00Z host worker[1]: ERROR historical startup failure req=old1\n"
                    "2026-12-25T10:01:00Z host worker[1]: ERROR unhandled KeyError on checkout req=new2\n"
                ),
                stderr="",
            )
        # Docker wrapper call (sudo -n <wrapper> ... or <wrapper> ...)
        container = cmd[-1]
        docker_calls.append(container)
        if container == "container-1":
            return SimpleNamespace(returncode=1, stdout="", stderr="Error: No such container: container-1")
        if tick_phase["step"] == 1:
            return SimpleNamespace(
                returncode=0,
                stdout="ERROR historical docker error before boot\n",
                stderr="",
            )
        if container == "container-0":
            return SimpleNamespace(
                returncode=0,
                stdout=(
                    "ERROR historical docker error before boot\n"
                    "CRITICAL Paddle API returned 403 Invalid API key for billing\n"
                ),
                stderr="",
            )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_subprocess_run)

    # Tick 1 (Prime): zero historical incidents emitted, caps enforced, watched skipped
    res1 = reader.poll_once(prime_only=True, now_unix=1700000000)
    assert res1["units_polled"] == MAX_UNITS_PER_TICK
    assert res1["containers_polled"] == MAX_CONTAINERS_PER_TICK
    assert "watched-api.service" not in journal_calls
    assert len(emitted) == 0

    # Tick 2: delta only! No duplicate historical line replay.
    journal_calls.clear()
    docker_calls.clear()
    tick_phase["step"] = 2
    res2 = reader.poll_once(prime_only=False, now_unix=1700000050)
    assert res2["events_emitted"] >= 2

    docker_ev = next((e for e in emitted if e.get("source_file") == "docker://container-0"), None)
    assert docker_ev is not None
    assert docker_ev["process_name"] == "docker:container-0"
    assert "historical" not in docker_ev["log_context"]
    assert "403" in docker_ev["log_context"]

    # Wait: container-1 failed twice across tick 1 and tick 2 -> should be disabled for DISABLED_TARGET_COOLDOWN_TICKS
    assert reader._disabled_until_tick.get("docker://container-1", 0) > reader._tick_counter
    assert reader._disabled_until_tick["docker://container-1"] == reader._tick_counter + DISABLED_TARGET_COOLDOWN_TICKS

    docker_calls.clear()
    reader.poll_once(prime_only=False, now_unix=1700000100)
    assert "container-1" not in docker_calls
