"""
logxal Agent — Service Detection Engine

Scans the server to detect installed services, applications, and infrastructure.
Returns a structured dict of detected services with their ports and log paths.

Used during installation and periodic config sync to ensure the agent only
monitors services that actually exist on this server.
"""

from __future__ import annotations

import hashlib
import json
import glob
import os
import re
import shutil
import subprocess
from typing import Optional

from collectors.processes import find_active_pm2_homes
from executor.safe_log_reader import expand_log_paths
from utils.docker_helper import is_docker_available, resolve_docker_readonly_command
from utils.logger import get_logger

logger = get_logger("collectors.service_detector")

# Minimal safe environment for subprocess calls
SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}

FINGERPRINT_VERSION = 1


def _fingerprint(parts: list[str]) -> str:
    raw = "|".join(parts).encode("utf-8")
    return f"v{FINGERPRINT_VERSION}:" + hashlib.sha256(raw).hexdigest()[:32]


def _service_entry(
    *,
    detected: bool,
    service_type: str,
    manager_type: str,
    runtime: Optional[str],
    display_name: str,
    identity_parts: list[str],
    ports: Optional[list[int]] = None,
    log_paths: Optional[list[str]] = None,
    evidence: Optional[dict] = None,
    metadata: Optional[dict] = None,
) -> dict:
    entry = {
        "detected": bool(detected),
        "service_type": service_type,
        "manager_type": manager_type,
        "runtime": runtime,
        "display_name": display_name,
        "identity_fingerprint": _fingerprint(identity_parts),
        "fingerprint_version": FINGERPRINT_VERSION,
        "ports": list(ports or []),
        "log_paths": list(log_paths or []),
    }
    if evidence:
        entry["evidence"] = evidence
    if metadata:
        entry.update(metadata)
    return entry


# ---------------------------------------------------------------------------
# Detectable service definitions
# ---------------------------------------------------------------------------

DETECTABLE_SERVICES: dict[str, dict] = {
    "docker": {
        "check": "command",
        "cmd": "docker",
        "ports": [],
        "log_paths": [],
    },
    "nginx": {
        "check": "service",
        "names": ["nginx"],
        "ports": [80, 443],
        "log_paths": ["/var/log/nginx/error.log"],
    },
    "apache2": {
        "check": "service",
        "names": ["apache2", "httpd"],
        "ports": [80, 443],
        "log_paths": ["/var/log/apache2/error.log", "/var/log/httpd/error_log"],
    },
    "mysql": {
        "check": "service",
        "names": ["mysql", "mysqld", "mariadb"],
        "ports": [3306],
        "log_paths": ["/var/log/mysql/error.log", "/var/log/mariadb/mariadb.log"],
    },
    "postgresql": {
        "check": "service",
        "names": ["postgres", "postgresql"],
        "ports": [5432],
        "log_paths": ["/var/log/postgresql/"],
    },
    "redis": {
        "check": "service",
        "names": ["redis-server"],
        "ports": [6379],
        "log_paths": ["/var/log/redis/redis-server.log"],
    },
    "mongodb": {
        "check": "service",
        "names": ["mongod", "mongos"],
        "ports": [27017],
        "log_paths": ["/var/log/mongodb/mongod.log"],
    },
    "rabbitmq": {
        "check": "service",
        "names": ["rabbitmq-server"],
        "ports": [5672, 15672],
        "log_paths": ["/var/log/rabbitmq/"],
    },
    "pm2": {
        "check": "command",
        "cmd": "pm2",
        "ports": [],
        "log_paths": [],
    },
    "nodejs": {
        "check": "command",
        "cmd": "node",
        "ports": [],
        "log_paths": [],
    },
    "python3": {
        "check": "command",
        "cmd": "python3",
        "ports": [],
        "log_paths": [],
    },
    "ssh": {
        "check": "service",
        "names": ["sshd"],
        "ports": [22],
        "log_paths": ["/var/log/auth.log", "/var/log/secure"],
    },
    "fail2ban": {
        "check": "service",
        "names": ["fail2ban-server", "fail2ban"],
        "ports": [],
        "log_paths": ["/var/log/fail2ban.log"],
    },
    "ufw": {
        "check": "command",
        "cmd": "ufw",
        "ports": [],
        "log_paths": ["/var/log/ufw.log"],
    },
    "certbot": {
        "check": "command",
        "cmd": "certbot",
        "ports": [],
        "log_paths": [],
    },
    "elasticsearch": {
        "check": "service",
        "names": ["elasticsearch"],
        "ports": [9200, 9300],
        "log_paths": ["/var/log/elasticsearch/"],
    },
    "memcached": {
        "check": "service",
        "names": ["memcached"],
        "ports": [11211],
        "log_paths": [],
    },
    "caddy": {
        "check": "service",
        "names": ["caddy"],
        "ports": [80, 443],
        "log_paths": ["/var/log/caddy/"],
    },
    "traefik": {
        "check": "service",
        "names": ["traefik"],
        "ports": [80, 443, 8080],
        "log_paths": ["/var/log/traefik/"],
    },
    "haproxy": {
        "check": "service",
        "names": ["haproxy"],
        "ports": [80, 443],
        "log_paths": ["/var/log/haproxy.log"],
    },
    "supervisor": {
        "check": "service",
        "names": ["supervisord", "supervisor"],
        "ports": [],
        "log_paths": ["/var/log/supervisor/supervisord.log"],
    },
    "prometheus": {
        "check": "service",
        "names": ["prometheus"],
        "ports": [9090],
        "log_paths": ["/var/log/prometheus/"],
    },
    "grafana": {
        "check": "service",
        "names": ["grafana-server"],
        "ports": [3000],
        "log_paths": ["/var/log/grafana/"],
    },
}


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def _is_process_running(names: list[str]) -> bool:
    """Check if any process matching the given names is currently running."""
    try:
        import psutil
        running = set()
        for proc in psutil.process_iter(["name"]):
            try:
                name = proc.info["name"]
                if name:
                    running.add(name.lower())
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        for name in names:
            if name.lower() in running:
                return True
    except ImportError:
        # psutil not available — fall back to pgrep
        for name in names:
            try:
                result = subprocess.run(
                    ["pgrep", "-x", name],
                    capture_output=True,
                    timeout=5,
                    env=SAFE_ENV,
                )
                if result.returncode == 0:
                    return True
            except (subprocess.TimeoutExpired, FileNotFoundError):
                continue

    return False


def _is_systemd_service(names: list[str]) -> bool:
    """Check if any of the given names is a known systemd service (active or enabled)."""
    for name in names:
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "--quiet", name],
                capture_output=True,
                timeout=5,
                env=SAFE_ENV,
            )
            if result.returncode == 0:
                return True
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue

        # Also check if enabled (might be stopped temporarily)
        try:
            result = subprocess.run(
                ["systemctl", "is-enabled", "--quiet", name],
                capture_output=True,
                timeout=5,
                env=SAFE_ENV,
            )
            if result.returncode == 0:
                return True
        except (subprocess.TimeoutExpired, FileNotFoundError):
            continue

    return False


def _get_systemd_match(names: list[str]) -> Optional[str]:
    for name in names:
        try:
            result = subprocess.run(
                ["systemctl", "is-active", "--quiet", name],
                capture_output=True,
                timeout=5,
                env=SAFE_ENV,
            )
            if result.returncode == 0:
                return name
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

        try:
            result = subprocess.run(
                ["systemctl", "is-enabled", "--quiet", name],
                capture_output=True,
                timeout=5,
                env=SAFE_ENV,
            )
            if result.returncode == 0:
                return name
        except (subprocess.TimeoutExpired, FileNotFoundError):
            pass

    return None


def _detect_docker_containers() -> dict[str, dict]:
    """Detect running Docker containers and emit per-container identities."""
    if not is_docker_available():
        return {}

    try:
        result = subprocess.run(
            resolve_docker_readonly_command(
                ["ps", "-a", "--format", "{{.ID}}||{{.Names}}||{{.Image}}||{{.Status}}"]
            ),
            capture_output=True,
            text=True,
            timeout=10,
            env=SAFE_ENV,
            shell=False,
        )
        if result.returncode != 0:
            return {}

        services: dict[str, dict] = {}
        containers: list[dict] = []
        all_existing_names: list[str] = []
        for line in result.stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split("||")
            if len(parts) < 4:
                continue
            container_id, name, image, status = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
            if not container_id or not name:
                continue
            if name not in all_existing_names and len(all_existing_names) < 100:
                all_existing_names.append(name)
            if not status.lower().startswith("up"):
                continue
            key = f"docker_container:{name}"
            services[key] = _service_entry(
                detected=True,
                service_type="docker_container",
                manager_type="docker",
                runtime=None,
                display_name=name,
                identity_parts=["docker_container", container_id],
                ports=[],
                log_paths=[],
                evidence={"container_id": container_id, "image": image, "status": status},
                metadata={"container_name": name},
            )
            containers.append({"name": name, "id": container_id, "image": image, "status": status})

        if containers or all_existing_names:
            services["_docker_containers"] = {
                "detected": True,
                "containers": containers,
                "all_existing_names": all_existing_names,
                "count": len(containers),
            }
        return services
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        pass

    return {}


def _detect_dev_processes() -> dict[str, dict]:
    services: dict[str, dict] = {}

    try:
        import psutil
    except ImportError:
        return {}

    found: dict[str, int] = {}
    process_meta: list[dict] = []
    seen_dev_apps: set[tuple[str, str]] = set()

    for proc in psutil.process_iter(["pid", "name", "cmdline", "cwd"]):
        try:
            pid = proc.info.get("pid")
            name = (proc.info.get("name") or "").lower()
            cmdline = proc.info.get("cmdline") or []
            cwd = proc.info.get("cwd") or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

        cwd = cwd.strip() if isinstance(cwd, str) and cwd.startswith("/") else ""
        inferred_dir = ""
        if not cwd and isinstance(cmdline, (list, tuple)):
            for arg in cmdline[1:]:
                if isinstance(arg, str) and arg.startswith("/") and not arg.startswith(("/usr/bin/", "/bin/", "/usr/local/bin/")):
                    inferred_dir = os.path.dirname(arg) or arg
                    break
        effective_dir = cwd or inferred_dir

        if effective_dir and (
            effective_dir.startswith("/opt/logxal/")
            or effective_dir.startswith("/var/lib/docker/")
            or effective_dir.startswith("/run/docker/")
            or effective_dir.startswith("/var/snap/docker/")
            or effective_dir.startswith("/snap/docker/")
            or effective_dir in ("/app",)
        ):
            continue

        if isinstance(pid, int) and pid > 0:
            try:
                with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8", errors="replace") as f:
                    cg = f.read()
                if "docker" in cg or "kubepods" in cg or "containerd" in cg:
                    continue
            except OSError:
                pass

        cmd_join = " ".join(cmdline).lower()
        runtime: Optional[str] = None
        service_type: Optional[str] = None
        display_name: Optional[str] = None

        if "next-server" in cmd_join or " next start" in cmd_join:
            runtime = "node"
            service_type = "nextjs_app"
            display_name = f"nextjs:{effective_dir}" if effective_dir else "nextjs"
        elif name == "node" and "pm2" not in cmd_join:
            runtime = "node"
            service_type = "node_app"
            display_name = f"node:{effective_dir}" if effective_dir else "node"
        elif "uvicorn" in cmd_join:
            runtime = "python"
            service_type = "uvicorn_app"
            display_name = f"uvicorn:{effective_dir}" if effective_dir else "uvicorn"
        elif "gunicorn" in cmd_join:
            runtime = "python"
            service_type = "gunicorn_app"
            display_name = f"gunicorn:{effective_dir}" if effective_dir else "gunicorn"

        if not service_type:
            continue

        app_identity = effective_dir or " ".join(str(x) for x in cmdline[:3]) or f"pid:{pid}"
        app_key = (service_type, app_identity)
        if app_key in seen_dev_apps:
            continue
        seen_dev_apps.add(app_key)

        found[service_type] = found.get(service_type, 0) + 1
        key = f"{service_type}:{found[service_type]}"
        services[key] = _service_entry(
            detected=True,
            service_type=service_type,
            manager_type="raw_process",
            runtime=runtime,
            display_name=display_name or service_type,
            identity_parts=["raw_process", service_type, app_identity],
            ports=[],
            log_paths=[],
            evidence={"cwd": cwd, "effective_dir": effective_dir, "cmdline": cmdline},
        )
        process_meta.append({"service_type": service_type, "cwd": effective_dir, "cmdline": cmdline})

    if process_meta:
        services["_dev_processes"] = {
            "detected": True,
            "processes": process_meta,
            "counts": found,
        }

    return services


def _detect_pm2_processes() -> dict[str, dict]:
    """Detect PM2-managed processes from existing running PM2 daemons."""
    if not shutil.which("pm2"):
        return {}

    active_homes = find_active_pm2_homes()
    if not active_homes:
        # Never spawn a blank PM2 God Daemon during detection
        return {}

    services: dict[str, dict] = {}
    names: list[str] = []
    seen_names: set[str] = set()

    for pm2_home, home_dir in active_homes:
        pm2_env = dict(SAFE_ENV)
        if pm2_home:
            pm2_env["PM2_HOME"] = pm2_home
        if home_dir:
            pm2_env["HOME"] = home_dir
        try:
            result = subprocess.run(
                ["pm2", "jlist"],
                capture_output=True,
                text=True,
                timeout=10,
                env=pm2_env,
            )
            if result.returncode != 0:
                continue

            processes = json.loads(result.stdout)
            if not isinstance(processes, list) or not processes:
                continue

            for p in processes:
                if not isinstance(p, dict):
                    continue
                name = p.get("name") or "unknown"
                if name in seen_names:
                    continue
                seen_names.add(name)
                pm_id = p.get("pm_id")
                pm2_env_info = p.get("pm2_env") or {}
                status = pm2_env_info.get("status")
                log_paths: list[str] = []
                for lp in (
                    pm2_env_info.get("pm_out_log_path"),
                    pm2_env_info.get("pm_err_log_path"),
                    pm2_env_info.get("pm_log_path"),
                ):
                    if not isinstance(lp, str) or not lp:
                        continue
                    norm = os.path.expanduser(lp)
                    if os.path.isfile(norm):
                        log_paths.append(norm)
                names.append(name)
                key = f"pm2_app:{name}"
                services[key] = _service_entry(
                    detected=True,
                    service_type="pm2_app",
                    manager_type="pm2",
                    runtime=None,
                    display_name=name,
                    identity_parts=["pm2_app", str(name)],
                    ports=[],
                    log_paths=log_paths,
                    evidence={
                        "pm_id": pm_id,
                        "status": status,
                        "cwd": pm2_env_info.get("pm_cwd"),
                    },
                    metadata={"confidence": 85},
                )
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError, Exception):
            continue

    if not names:
        return {}

    services["_pm2_processes"] = {
        "detected": True,
        "processes": names,
        "count": len(names),
    }
    return services


def _detect_ssl_certificates() -> dict[str, dict]:
    """Detect SSL certificates managed by certbot / Let's Encrypt."""
    certs: list[dict] = []

    # Check Let's Encrypt live certificates
    le_dir = "/etc/letsencrypt/live"
    if os.path.isdir(le_dir):
        try:
            for domain_dir in os.listdir(le_dir):
                cert_path = os.path.join(le_dir, domain_dir, "cert.pem")
                if os.path.isfile(cert_path):
                    certs.append({
                        "domain": domain_dir,
                        "path": cert_path,
                        "issuer": "letsencrypt",
                    })
        except PermissionError:
            pass

    if certs:
        ssl_certs_entry: dict = {
            "ssl_certificates": {
                "detected": True,
                "certificates": certs,
                "count": len(certs),
                "service_type": "ssl_certificates",
                "manager_type": "certbot",
            }
        }
        return ssl_certs_entry

    return {}


def _detect_web_apps() -> dict[str, dict]:
    """Detect common web application frameworks by marker files."""
    apps: dict[str, dict] = {}

    # WordPress
    wp_configs = glob.glob("/var/www/*/wp-config.php")
    if wp_configs:
        apps["wordpress"] = {
            "detected": True,
            "instances": [os.path.dirname(p) for p in wp_configs],
        }

    # Laravel
    artisan_files = glob.glob("/var/www/*/artisan")
    if artisan_files:
        apps["laravel"] = {
            "detected": True,
            "instances": [os.path.dirname(p) for p in artisan_files],
        }

    # Django
    manage_files = glob.glob("/var/www/*/manage.py")
    if manage_files:
        apps["django"] = {
            "detected": True,
            "instances": [os.path.dirname(p) for p in manage_files],
        }

    return apps


def _detect_firewall() -> dict[str, dict]:
    """Detect firewall status (ufw or iptables)."""
    firewall_info: dict = {"detected": False}

    ufw_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh"
    ufw_cmd: Optional[list[str]] = None
    if os.geteuid() != 0 and os.path.isfile(ufw_wrapper):
        ufw_cmd = ["sudo", "-n", ufw_wrapper, "status"]
    elif shutil.which("ufw"):
        ufw_cmd = ["ufw", "status"]

    if ufw_cmd is not None:
        try:
            result = subprocess.run(
                ufw_cmd,
                capture_output=True,
                text=True,
                timeout=10,
                env=SAFE_ENV,
            )
            if result.returncode == 0:
                status_line = result.stdout.strip().splitlines()[0] if result.stdout else ""
                firewall_info = {
                    "detected": True,
                    "type": "ufw",
                    "service_type": "firewall",
                    "manager_type": "ufw",
                    "active": bool(re.search(r"\bstatus:\s*active\b", status_line, re.I)),
                }
        except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
            # AG-30: Never fall back to `systemctl is-active ufw` (stays active even when rules disabled)
            pass

    if firewall_info.get("detected"):
        return {"firewall": firewall_info}

    return {}


def _detect_listening_ports() -> list[int]:
    """Detect ports currently listening on 0.0.0.0 (publicly exposed)."""
    ports: list[int] = []
    try:
        result = subprocess.run(
            ["ss", "-tlnH"],
            capture_output=True,
            text=True,
            timeout=10,
            env=SAFE_ENV,
        )
        if result.returncode == 0:
            for line in result.stdout.strip().splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    local_addr = parts[3]
                    # Extract port from "0.0.0.0:80" or "*:80" or ":::80"
                    if ":" in local_addr:
                        port_str = local_addr.rsplit(":", 1)[-1]
                        try:
                            ports.append(int(port_str))
                        except ValueError:
                            continue
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass

    return sorted(set(ports))


# ---------------------------------------------------------------------------
# Main detection entry point
# ---------------------------------------------------------------------------

def _detect_cdn_proxy() -> str | None:
    """Detect whether Nginx/reverse-proxy sits behind Cloudflare CDN edge IPs."""
    candidates = [
        "/etc/nginx/nginx.conf",
        "/etc/nginx/conf.d/cloudflare-realip.conf",
        "/etc/nginx/conf.d/realip.conf",
    ]
    for folder in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        if os.path.isdir(folder):
            try:
                for entry in sorted(os.listdir(folder))[:25]:
                    candidates.append(os.path.join(folder, entry))
            except OSError:
                pass
    for path in candidates:
        try:
            if not os.path.isfile(path):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read(32768)
            if "CF-Connecting-IP" in content or "173.245.48.0/20" in content:
                return "cloudflare"
        except OSError:
            continue
    return None


def detect_services() -> dict[str, dict]:
    """
    Scan the system and return a dict of all detected services.

    Returns:
        Dict mapping service names to detection metadata:
        {
            "nginx": {"detected": True, "ports": [80, 443], "log_paths": [...]},
            "docker": {"detected": True, "ports": []},
            "docker_containers": {"detected": True, "containers": ["web", "db"]},
            ...
        }
    """
    results: dict[str, dict] = {}

    for name, spec in DETECTABLE_SERVICES.items():
        detected = False
        manager_type = "unknown"

        if spec["check"] == "command":
            detected = shutil.which(spec["cmd"]) is not None
            manager_type = "binary"
        elif spec["check"] == "service":
            matched_unit = _get_systemd_match(spec["names"])
            if matched_unit:
                detected = True
                manager_type = "systemd"
            elif _is_process_running(spec["names"]):
                detected = True
                manager_type = "process"

        if detected:
            if manager_type == "systemd":
                confidence = 95
            elif manager_type == "process":
                confidence = 80
            elif manager_type == "binary":
                confidence = 75
            else:
                confidence = 60

            # Filter log paths to only those that actually exist
            existing_logs = []
            for lp in spec.get("log_paths", []):
                if lp.endswith("/"):
                    # Directory — check if exists
                    if os.path.isdir(lp):
                        existing_logs.append(lp)
                elif os.path.isfile(lp):
                    existing_logs.append(lp)

            runtime = None
            if name in ("nodejs",):
                runtime = "node"
            elif name in ("python3",):
                runtime = "python"
            elif name in ("nginx", "apache2"):
                runtime = name

            results[name] = _service_entry(
                detected=True,
                service_type=name,
                manager_type=manager_type,
                runtime=runtime,
                display_name=name,
                identity_parts=[name, manager_type, name],
                ports=spec.get("ports", []),
                log_paths=existing_logs,
                evidence={"check": spec.get("check"), "names": spec.get("names"), "cmd": spec.get("cmd")},
                metadata={"confidence": confidence},
            )
            logger.debug("service_detected", service=name)
        else:
            results[name] = {"detected": False}

    # Additional detections (isolated so one failing probe cannot abort discovery)
    for detector_name, detector_fn in (
        ("docker_containers", _detect_docker_containers),
        ("pm2_processes", _detect_pm2_processes),
        ("dev_processes", _detect_dev_processes),
        ("ssl_certificates", _detect_ssl_certificates),
        ("web_apps", _detect_web_apps),
        ("firewall", _detect_firewall),
    ):
        try:
            detected_map = detector_fn()
            if isinstance(detected_map, dict):
                results.update(detected_map)
        except Exception as exc:
            logger.warning("service_subdetector_failed", detector=detector_name, error=str(exc))

    try:
        cdn_proxy = _detect_cdn_proxy()
        if cdn_proxy:
            results["_proxy_context"] = {
                "detected": True,
                "proxy_behind_cdn": cdn_proxy,
            }
    except Exception as exc:
        logger.warning("service_subdetector_failed", detector="cdn_proxy", error=str(exc))

    # Detect listening ports
    try:
        listening = _detect_listening_ports()
        if listening:
            results["_listening_ports"] = {
                "detected": True,
                "ports": listening,
            }
    except Exception as exc:
        logger.warning("service_subdetector_failed", detector="listening_ports", error=str(exc))

    logger.info(
        "service_detection_completed",
        total_detected=len([k for k, v in results.items() if v.get("detected")]),
        services=list(results.keys()),
    )

    return results


def get_default_monitoring_config(detected: dict[str, dict]) -> dict:
    """
    Given detection results, produce a default monitoring configuration.

    Returns dict with:
        - monitored_processes: list of process names to watch
        - monitored_ports: list of ports to check
        - monitored_log_files: list of log file paths to tail
        - command_whitelist: list of commands relevant to detected services
    """
    processes: list[str] = []
    ports: list[int] = []
    log_files: list[str] = []
    whitelist: list[str] = [
        # Always-available diagnostic commands
        "df -h",
        "free -m",
        "ps aux",
        "du -sh /var/log",
        "logxal-uninstall",
    ]

    # Map service name → process monitoring + commands
    SERVICE_CONFIG = {
        "nginx": {
            "processes": ["nginx"],
            "ports": [80, 443],
            "commands": [
                "systemctl restart nginx",
                "nginx -t",
                "journalctl -n 50 -u nginx",
            ],
        },
        "apache2": {
            "processes": ["apache2"],
            "ports": [80, 443],
            "commands": [
                "systemctl restart apache2",
                "journalctl -n 50 -u apache2",
            ],
        },
        "mysql": {
            "processes": ["mysql"],
            "ports": [3306],
            "commands": [
                "systemctl restart mysql",
                "journalctl -n 50 -u mysql",
            ],
        },
        "postgresql": {
            "processes": ["postgres"],
            "ports": [5432],
            "commands": [
                "systemctl restart postgresql",
                "journalctl -n 50 -u postgresql",
            ],
        },
        "redis": {
            "processes": ["redis-server"],
            "ports": [6379],
            "commands": [
                "systemctl restart redis",
                "journalctl -n 50 -u redis",
            ],
        },
        "mongodb": {
            "processes": ["mongod"],
            "ports": [27017],
            "commands": [
                "systemctl restart mongod",
                "journalctl -n 50 -u mongod",
            ],
        },
        "rabbitmq": {
            "processes": ["rabbitmq-server"],
            "ports": [5672],
            "commands": [
                "systemctl restart rabbitmq-server",
                "journalctl -n 50 -u rabbitmq-server",
            ],
        },
        "docker": {
            "processes": ["dockerd"],
            "ports": [],
            "commands": [
                "systemctl restart docker",
                "journalctl -n 50 -u docker",
                "docker info",
                "docker ps --all",
            ],
        },
        "pm2": {
            "processes": [],
            "ports": [],
            "commands": ["pm2 restart all"],
        },
        "ssh": {
            "processes": ["sshd"],
            "ports": [22],
            "commands": [],
        },
        "fail2ban": {
            "processes": ["fail2ban-server"],
            "ports": [],
            "commands": [
                "systemctl restart fail2ban",
                "journalctl -n 50 -u fail2ban",
            ],
        },
        "ufw": {
            "processes": [],
            "ports": [],
            "commands": ["ufw status"],
        },
        "elasticsearch": {
            "processes": ["elasticsearch"],
            "ports": [9200],
            "commands": [
                "systemctl restart elasticsearch",
                "journalctl -n 50 -u elasticsearch",
            ],
        },
        "caddy": {
            "processes": ["caddy"],
            "ports": [80, 443],
            "commands": [
                "systemctl restart caddy",
                "journalctl -n 50 -u caddy",
            ],
        },
        "traefik": {
            "processes": ["traefik"],
            "ports": [80, 443, 8080],
            "commands": [
                "systemctl restart traefik",
                "journalctl -n 50 -u traefik",
            ],
        },
        "haproxy": {
            "processes": ["haproxy"],
            "ports": [80, 443],
            "commands": [
                "systemctl restart haproxy",
                "journalctl -n 50 -u haproxy",
            ],
        },
        "supervisor": {
            "processes": ["supervisord"],
            "ports": [],
            "commands": [
                "systemctl restart supervisor",
                "journalctl -n 50 -u supervisor",
            ],
        },
        "prometheus": {
            "processes": ["prometheus"],
            "ports": [9090],
            "commands": [
                "systemctl restart prometheus",
                "journalctl -n 50 -u prometheus",
            ],
        },
        "grafana": {
            "processes": ["grafana-server"],
            "ports": [3000],
            "commands": [
                "systemctl restart grafana-server",
                "journalctl -n 50 -u grafana-server",
            ],
        },
    }

    for svc_name, svc_info in detected.items():
        if not svc_info.get("detected"):
            continue

        if svc_name == "_pm2_processes":
            for pm2_app in svc_info.get("processes", []):
                proc_name = f"pm2:{pm2_app}"
                if proc_name not in processes:
                    processes.append(proc_name)
            continue

        if svc_name == "_docker_containers":
            for container in svc_info.get("containers", []):
                name = container.get("name") if isinstance(container, dict) else container
                if not name:
                    continue
                proc_name = f"docker:{name}"
                if proc_name not in processes:
                    processes.append(proc_name)
            continue

        if svc_name == "_dev_processes":
            for dev_proc in svc_info.get("processes", []):
                if isinstance(dev_proc, dict):
                    dev_proc = dev_proc.get("service_type")
                if dev_proc and dev_proc not in processes:
                    processes.append(dev_proc)
            continue

        # ── Skip other meta-keys ──────────────────────────────────────────────
        if svc_name.startswith("_"):
            continue

        config = SERVICE_CONFIG.get(svc_name)
        if config:
            processes.extend(config["processes"])
            ports.extend(config["ports"])
            whitelist.extend(config["commands"])

        # Add detected log paths (expand trailing-'/' dir hints into newest *.log files)
        for lp in expand_log_paths(svc_info.get("log_paths", [])):
            if lp not in log_files:
                log_files.append(lp)

    # Always watch syslog/auth.log if they exist
    for default_log in ["/var/log/syslog", "/var/log/auth.log"]:
        if os.path.isfile(default_log) and default_log not in log_files:
            log_files.append(default_log)

    # Deduplicate
    processes = list(dict.fromkeys(processes))
    ports = sorted(set(ports))
    whitelist = list(dict.fromkeys(whitelist))

    return {
        "monitored_processes": processes,
        "monitored_ports": ports,
        "monitored_log_files": log_files,
        "command_whitelist": whitelist,
    }
