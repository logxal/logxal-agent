"""Regression tests for service_detector resilience and sub-detector isolation."""

from unittest.mock import patch

from collectors import service_detector


def test_detect_services_returns_dict_with_context_and_isolates_subdetector_failures():
    """detect_services() must always return a dict and isolate failing sub-detectors."""
    with (
        patch.object(service_detector.shutil, "which", return_value=None),
        patch.object(service_detector, "_get_systemd_match", return_value=None),
        patch.object(service_detector, "_is_process_running", return_value=False),
        patch.object(service_detector, "_detect_docker_containers", side_effect=RuntimeError("docker socket boom")),
        patch.object(service_detector, "_detect_pm2_processes", return_value={"pm2_api": {"detected": True, "type": "pm2"}}),
        patch.object(service_detector, "_detect_dev_processes", return_value={}),
        patch.object(service_detector, "_detect_ssl_certificates", side_effect=OSError("cert permission denied")),
        patch.object(service_detector, "_detect_web_apps", return_value={}),
        patch.object(service_detector, "_detect_firewall", return_value={"ufw": {"detected": True, "type": "firewall"}}),
        patch.object(service_detector, "_detect_cdn_proxy", return_value="cloudflare"),
        patch.object(service_detector, "_detect_listening_ports", return_value=[80, 443]),
    ):
        detected = service_detector.detect_services()

    assert isinstance(detected, dict)
    assert detected["pm2_api"]["detected"] is True
    assert detected["ufw"]["detected"] is True
    assert detected["_proxy_context"] == {"detected": True, "proxy_behind_cdn": "cloudflare"}
    assert detected["_listening_ports"] == {"detected": True, "ports": [80, 443]}


def test_detect_services_survives_cdn_and_port_probe_exceptions():
    """Exceptions inside _detect_cdn_proxy or _detect_listening_ports must not crash detect_services()."""
    with (
        patch.object(service_detector.shutil, "which", return_value=None),
        patch.object(service_detector, "_get_systemd_match", return_value=None),
        patch.object(service_detector, "_is_process_running", return_value=False),
        patch.object(service_detector, "_detect_docker_containers", return_value={}),
        patch.object(service_detector, "_detect_pm2_processes", return_value={}),
        patch.object(service_detector, "_detect_dev_processes", return_value={}),
        patch.object(service_detector, "_detect_ssl_certificates", return_value={}),
        patch.object(service_detector, "_detect_web_apps", return_value={}),
        patch.object(service_detector, "_detect_firewall", return_value={}),
        patch.object(service_detector, "_detect_cdn_proxy", side_effect=RuntimeError("cdn check failed")),
        patch.object(service_detector, "_detect_listening_ports", side_effect=RuntimeError("ss failed")),
    ):
        detected = service_detector.detect_services()

    assert isinstance(detected, dict)
    assert "_proxy_context" not in detected
    assert "_listening_ports" not in detected
