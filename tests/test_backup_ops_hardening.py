"""Static and behavioral regression checks for op_backup_ops.sh and op_docker_deploy.sh."""

from __future__ import annotations

from pathlib import Path

from collectors import app_impact
from executor import whitelist
from utils.workload_log_reader import WorkloadLogReader

_AGENT_ROOT = Path(__file__).resolve().parent.parent


def test_op_backup_ops_uses_work_dir_and_tar_end_of_options():
    src = (_AGENT_ROOT / "sudoers-ops" / "op_backup_ops.sh").read_text(encoding="utf-8")
    assert src.count("_publish_work_output() {") == 1
    assert src.count("_stage_input_immutable() {") == 1
    assert 'tar czf "$WORK_OUT" -C "$TARGET" -- .' in src
    assert 'tar czf "$WORK_OUT" -C "$(dirname "$TARGET")" -- "$TARGET_BASE"' in src
    assert '[[ "$TARGET_BASE" != -* ]]' in src
    assert '> "$OUTPUT_FILE"' not in src
    assert 'mysqldump --single-transaction -r "$OUTPUT_FILE"' not in src


def test_whitelist_blocks_control_network_and_compose_flag_smuggling():
    ok_ctrl, reason_ctrl = whitelist._is_safe_docker_deploy_wrapper_args(
        ["run", "-d", "--network", "logxal-proxy-ctrl", "alpine"]
    )
    assert ok_ctrl is False
    assert "forbidden" in reason_ctrl.lower()

    ok_connect, reason_connect = whitelist._is_safe_docker_deploy_wrapper_args(
        ["network", "connect", "logxal-proxy-ctrl", "my-app"]
    )
    assert ok_connect is False
    assert "disallowed" in reason_connect.lower() or "forbidden" in reason_connect.lower()

    ok_smuggle, reason_smuggle = whitelist._is_safe_docker_deploy_wrapper_args(
        ["compose", "--progress", "plain", "exec", "app", "sh"]
    )
    assert ok_smuggle is False
    assert "disallowed" in reason_smuggle.lower()

    ok_valid, reason_valid = whitelist._is_safe_docker_deploy_wrapper_args(
        ["compose", "-p", "demo", "-f", "/opt/logxal-apps/demo/docker-compose.yml", "up", "-d"]
    )
    assert ok_valid is True, reason_valid


def test_python_tracebacks_not_silenced_by_healthy_http_traffic():
    windows: dict = {}
    cooldowns: dict = {}
    app_impact.reset_default_drain_miner()
    healthy_stats = {
        "available": True,
        "total_requests": 10000,
        "status_5xx": 0,
        "error_rate_pct": 0.0,
    }
    matched = None
    for i in range(app_impact.CLASS_C_WARN_THRESHOLD + 1):
        res, _hold = app_impact.evaluate_app_impact(
            [
                "Traceback (most recent call last):",
                '  File "worker.py", line 12, in run',
                "RuntimeError: background job crashed",
            ],
            "/var/log/worker.log",
            now_ts=1000.0 + i,
            pattern_windows=windows,
            escalate_cooldowns=cooldowns,
            http_traffic_stats=healthy_stats,
        )
        if res is not None:
            matched = res
    assert matched is not None
    assert matched.severity in ("warning", "critical")


def test_workload_log_reader_discovers_docker_container_prefix_and_display_name():
    reader = WorkloadLogReader(
        pipeline=object(),
        watched_files_getter=lambda: set(),
        service_identities_getter=lambda: [
            {
                "manager_type": "docker",
                "service_type": "docker_container",
                "service_name": "docker_container:my-api",
                "display_name": "my-api",
                "log_paths": [],
            }
        ],
    )
    _units, containers = reader._discover_targets()
    assert containers == ["my-api"]
