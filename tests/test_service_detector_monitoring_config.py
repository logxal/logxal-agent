from collectors.service_detector import DETECTABLE_SERVICES, get_default_monitoring_config


def test_default_monitoring_config_supports_pm2_and_docker_meta_keys():
    detected = {
        "pm2": {"detected": True, "log_paths": []},
        "_pm2_processes": {"detected": True, "processes": ["app1"], "count": 1},
        "pm2_app:app1": {"detected": True, "ports": [], "log_paths": []},
        "docker": {"detected": True, "log_paths": []},
        "_docker_containers": {"detected": True, "containers": [{"name": "c1"}], "count": 1},
        "docker_container:c1": {"detected": True, "ports": [], "log_paths": []},
        "nginx": {"detected": True, "ports": [80, 443], "log_paths": ["/var/log/nginx/error.log"]},
    }

    cfg = get_default_monitoring_config(detected)

    assert "pm2:app1" in cfg["monitored_processes"]
    assert "docker:c1" in cfg["monitored_processes"]
    assert "/var/log/nginx/error.log" in cfg["monitored_log_files"]
    assert "pm2 restart all" in cfg["command_whitelist"]


def test_docker_detectable_service_has_no_default_tcp_ports():
    assert DETECTABLE_SERVICES["docker"]["ports"] == []
