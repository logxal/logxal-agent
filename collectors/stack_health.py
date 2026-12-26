from __future__ import annotations

import os
import re
import signal
import socket
import subprocess
import ssl
import time
from typing import TYPE_CHECKING, Any, Optional

from utils.docker_helper import resolve_docker_readonly_command
from utils.logger import get_logger

if TYPE_CHECKING:
    from config import AgentConfig


logger = get_logger("collectors.stack_health")

_SAFE_ENV = SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
}
_NATIVE_SUBPROCESS_RUN = subprocess.run

_PERMISSION_DENIED_COOLDOWNS: dict[str, float] = {}
_PERMISSION_DENIED_COOLDOWN_SECONDS = 24 * 60 * 60
_DOCKER_CONSECUTIVE_TIMEOUTS = 0
_DOCKER_TIMEOUT_THRESHOLD = 3

SLOW_PROBE_INCIDENT_TYPES = frozenset({
    "nginx_bad_config",
    "apache_bad_config",
    "docker_daemon_unavailable",
    "ufw_inactive",
    "tls_cert_expiring",
    "monitoring_permission_denied",
})


def _is_permission_denied(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    t = text.lower()
    return any(
        marker in t
        for marker in (
            "permission denied",
            "eacces",
            "operation not permitted",
            "eperm",
            "password is required",
            "a terminal is required",
            "not allowed to execute",
            "may not run sudo",
        )
    )


def _is_read_only_fs_error(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    t = text.lower()
    return "read-only file system" in t or "erofs" in t


def _maybe_emit_permission_denied(
    incidents: list[dict],
    *,
    key: str,
    process_name: str,
    description: str,
    health_signals: dict,
) -> None:
    now = time.monotonic()
    last = _PERMISSION_DENIED_COOLDOWNS.get(key)
    if last is not None and (now - last) < _PERMISSION_DENIED_COOLDOWN_SECONDS:
        return
    _PERMISSION_DENIED_COOLDOWNS[key] = now
    incidents.append(
        {
            "type": "monitoring_permission_denied",
            "severity": "warning",
            "status": "unknown",
            "recommended_incident_severity": "warning",
            "process_name": process_name,
            "description": description,
            "health_signals": health_signals,
        }
    )


def _has_enabled_service(config: "AgentConfig", service_types: set[str]) -> bool:
    for s in getattr(config, "service_identities", []) or []:
        if not isinstance(s, dict):
            continue
        st = s.get("service_type") or s.get("service_name")
        if st in service_types:
            return True
    return False


def _resolve_db_probe_ports(
    config: "AgentConfig",
    *,
    service_types: set[str],
    process_names: set[str],
    default_port: int,
) -> tuple[bool, list[int]]:
    """Determine whether and on which local ports to probe Postgres/Redis.

    Skips host-level TCP/socket probing when the matching service identity is
    managed solely inside a Docker container without bound host ports.
    """
    monitored = list(getattr(config, "monitored_processes", []) or [])
    host_identities: list[dict] = []
    docker_identities: list[dict] = []

    for s in getattr(config, "service_identities", []) or []:
        if not isinstance(s, dict):
            continue
        st = str(s.get("service_type") or s.get("service_name") or "").lower()
        mgr = str(s.get("manager_type") or "").lower()
        dname = str(s.get("display_name") or "").lower()
        raw_meta = s.get("metadata")
        meta = raw_meta if isinstance(raw_meta, dict) else {}
        image = str(meta.get("image") or "").lower()

        is_matching = st in service_types or (
            st == "docker_container"
            and any(tok in dname or tok in image for tok in service_types)
        )
        if not is_matching:
            continue

        if mgr in ("docker", "docker_container") or st == "docker_container":
            docker_identities.append(s)
        else:
            host_identities.append(s)

    def _extract_ports(entries: list[dict]) -> list[int]:
        found: list[int] = []
        for entry in entries:
            raw_ports = entry.get("ports")
            if not isinstance(raw_ports, (list, tuple)):
                continue
            for p in raw_ports:
                try:
                    pi = int(p)
                    if 1 <= pi <= 65535 and pi not in found:
                        found.append(pi)
                except (TypeError, ValueError):
                    continue
        return found

    if host_identities:
        ports = _extract_ports(host_identities)
        return True, ports or [default_port]

    if docker_identities:
        bound_ports = _extract_ports(docker_identities)
        if bound_ports:
            return True, bound_ports
        # Managed solely as a Docker container with no bound host port
        return False, []

    if _has_monitored_process(monitored, process_names):
        return True, [default_port]

    return False, []


def _is_docker_db_port(
    config: "AgentConfig",
    *,
    service_types: set[str],
    port: int,
) -> bool:
    """Return True when `port` is published by a containerized Postgres/Redis service."""
    for s in getattr(config, "service_identities", []) or []:
        if not isinstance(s, dict):
            continue
        st = str(s.get("service_type") or s.get("service_name") or "").lower()
        mgr = str(s.get("manager_type") or "").lower()
        dname = str(s.get("display_name") or "").lower()
        raw_meta = s.get("metadata")
        meta = raw_meta if isinstance(raw_meta, dict) else {}
        image = str(meta.get("image") or "").lower()
        is_matching = st in service_types or (
            st in ("docker_container", "docker_compose_service")
            and any(tok in dname or tok in image for tok in service_types)
        )
        if not is_matching:
            continue
        if mgr not in ("docker", "docker_container", "docker_compose") and st not in (
            "docker_container",
            "docker_compose_service",
        ):
            continue
        raw_ports = s.get("ports")
        if not isinstance(raw_ports, (list, tuple)):
            continue
        for p in raw_ports:
            try:
                if int(p) == port:
                    return True
            except (TypeError, ValueError):
                continue
    return False


def _has_monitored_process(monitored: list[str], names: set[str]) -> bool:
    for p in monitored:
        if p in names:
            return True
    return False


def _run_cmd(args: list[str], timeout_s: float) -> tuple[int, str, str]:
    # Honor test monkeypatches on `subprocess.run` while using process-group Popen in production (`AG-51`).
    if subprocess.run is not _NATIVE_SUBPROCESS_RUN:
        try:
            res = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                env=SAFE_ENV,
            )
            return res.returncode, (res.stdout or "").strip(), (res.stderr or "").strip()
        except subprocess.TimeoutExpired:
            return 124, "", "timeout"
        except FileNotFoundError:
            return 127, "", "not_found"
        except OSError as e:
            return 1, "", str(e)

    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=SAFE_ENV,
            start_new_session=(os.name == "posix"),
        )
    except FileNotFoundError:
        return 127, "", "not_found"
    except OSError as e:
        return 1, "", str(e)

    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode or 0, (out or "").strip(), (err or "").strip()
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        else:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            pass
        return 124, "", "timeout"


def _systemctl_is_active(unit: str, timeout_s: float = 3) -> tuple[Optional[bool], str]:
    code, out, err = _run_cmd(["systemctl", "is-active", unit], timeout_s=timeout_s)
    if code == 127:
        return None, "systemctl_missing"
    if code == 0:
        return True, (out or "").strip() or "active"
    text = (out or err or "").strip()
    return False, text or "inactive"


def _tls_cert_days_remaining(
    host: str,
    port: int,
    timeout_s: float = 2.5,
    sni_host: Optional[str] = None,
) -> tuple[Optional[int], str]:
    import ipaddress

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    target_sni = (sni_host or host).strip()
    is_ip_literal = False
    try:
        ipaddress.ip_address(target_sni.strip("[]"))
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False
    wrap_kw: dict[str, Any] = {} if is_ip_literal or not target_sni else {"server_hostname": target_sni}
    try:
        with socket.create_connection((host, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, **wrap_kw) as ssock:
                cert = ssock.getpeercert()
                der_bytes = ssock.getpeercert(binary_form=True)
        not_after_raw = cert.get("notAfter") if isinstance(cert, dict) else None
        if isinstance(not_after_raw, str) and not_after_raw:
            ts = ssl.cert_time_to_seconds(not_after_raw)
            days = int((ts - time.time()) // 86400)
            return days, not_after_raw
        if der_bytes:
            try:
                from datetime import datetime, timezone
                from cryptography import x509

                parsed_cert = x509.load_der_x509_certificate(der_bytes)
                exp = getattr(parsed_cert, "not_valid_after_utc", None)
                if exp is None:
                    exp = parsed_cert.not_valid_after.replace(tzinfo=timezone.utc)
                days = int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
                return days, exp.isoformat()
            except Exception as parse_exc:
                return None, str(parse_exc)
        return None, "no_notAfter"
    except Exception as e:
        return None, str(e)


_MAX_TLS_PROBE_DOMAINS = 20
_VALID_SNI_HOST_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$")


def _normalize_tls_host(raw: object) -> list[str]:
    if isinstance(raw, (list, tuple)):
        candidates = raw
    elif isinstance(raw, str):
        candidates = re.split(r"[\s,]+", raw.strip())
    else:
        return []
    out: list[str] = []
    for item in candidates:
        if not isinstance(item, str):
            continue
        host = item.strip().rstrip(".").lower()
        if not host or "*" in host or host in ("localhost", "127.0.0.1", "_"):
            continue
        if len(host) <= 253 and _VALID_SNI_HOST_RE.match(host):
            out.append(host)
    return out


def _extract_https_probe_domains(config: "AgentConfig") -> tuple[bool, list[str]]:
    """Collect up to 20 unique non-wildcard HTTPS SNI domains for TLS cert checks."""
    https_enabled = False
    domains: list[str] = []
    seen: set[str] = set()

    def _add(host: str) -> None:
        if host not in seen and len(domains) < _MAX_TLS_PROBE_DOMAINS:
            seen.add(host)
            domains.append(host)

    for s in getattr(config, "service_identities", []) or []:
        if not isinstance(s, dict):
            continue
        raw_ports = s.get("ports")
        ports = raw_ports if isinstance(raw_ports, (list, tuple)) else []
        st = str(s.get("service_type") or s.get("service_name") or "").lower()
        has_443 = any(str(p) == "443" for p in ports)
        if has_443:
            https_enabled = True
        if has_443 or st in ("nginx", "caddy", "apache2", "httpd", "traefik", "haproxy"):
            raw_meta = s.get("metadata")
            meta = raw_meta if isinstance(raw_meta, dict) else {}
            for key_val in (
                meta.get("domain"),
                meta.get("domains"),
                meta.get("server_name"),
                meta.get("server_names"),
                meta.get("hostname"),
                s.get("domain"),
                s.get("domains"),
            ):
                for h in _normalize_tls_host(key_val):
                    https_enabled = True
                    _add(h)

    if not https_enabled:
        https_enabled = 443 in (getattr(config, "monitored_ports", []) or [])

    if https_enabled and len(domains) < _MAX_TLS_PROBE_DOMAINS:
        # Lightweight non-recursive config scan for multi-vhost reverse proxies
        proxy_files: list[str] = []
        for pattern in ("/etc/caddy/Caddyfile", "/etc/nginx/nginx.conf"):
            if os.path.isfile(pattern):
                proxy_files.append(pattern)
        for directory, suffix in (
            ("/etc/caddy/sites", ".caddy"),
            ("/etc/nginx/sites-enabled", ""),
            ("/etc/nginx/conf.d", ".conf"),
        ):
            try:
                if os.path.isdir(directory):
                    for entry in sorted(os.scandir(directory), key=lambda e: e.name)[:30]:
                        if entry.is_file() and (not suffix or entry.name.endswith(suffix)):
                            proxy_files.append(entry.path)
            except OSError:
                continue

        for pfile in proxy_files:
            if len(domains) >= _MAX_TLS_PROBE_DOMAINS:
                break
            try:
                with open(pfile, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read(65536)
            except OSError:
                continue
            if "/nginx/" in pfile:
                for match in re.findall(r"^\s*server_name\s+([^;#\n]+);", text, flags=re.MULTILINE):
                    for h in _normalize_tls_host(match):
                        _add(h)
            elif "/caddy/" in pfile:
                for header in re.findall(r"^\s*([^{\n#]+?)\s*\{", text, flags=re.MULTILINE):
                    for part in header.split(","):
                        clean_part = re.sub(r"^https?://", "", part.strip(), flags=re.IGNORECASE)
                        for h in _normalize_tls_host(clean_part):
                            _add(h)

    return https_enabled, domains


def _http_probe_any_ok(port: int, paths: list[str]) -> tuple[Optional[bool], dict]:
    import http.client
    import socket as _sock

    first_5xx: Optional[dict] = None
    saw_timeout = False
    try:
        last_idx = len(paths) - 1
        for idx, path in enumerate(paths):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
            try:
                conn.request("GET", path, headers={"User-Agent": "logxal-agent"})
                resp = conn.getresponse()
                status = resp.status
                resp.read(4096)  # Bound response read to 4 KiB to prevent 64M daemon OOM
                if status >= 500:
                    if first_5xx is None:
                        first_5xx = {"path": path, "status_code": status}
                    # Explicit /health or /api/health readiness 503 (or 502/504) MUST fail immediately rather than being masked by / 200
                    if (path in ("/health", "/api/health") and status in (502, 503, 504)) or idx >= last_idx:
                        return False, first_5xx
                    continue
                # 404 on optional health paths (/health, /api/health, /status) means
                # the endpoint is unimplemented; keep probing until a real route or final path.
                if status == 404 and idx < last_idx:
                    continue
                return True, {"path": path, "status_code": status}
            except (TimeoutError, _sock.timeout):
                saw_timeout = True
                continue
            except Exception:
                continue
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
    except Exception as e:
        return None, {"error": str(e)}
    if first_5xx is not None:
        return False, first_5xx
    if saw_timeout:
        return None, {"error": "no_http_response"}
    return None, {"error": "non_http_or_unreachable"}


def _redis_ping(host: str, port: int, timeout_s: float) -> tuple[bool, str]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout_s)
    try:
        s.connect((host, port))
        s.sendall(b"*1\r\n$4\r\nPING\r\n")
        data = s.recv(64)
        if data.startswith(b"+PONG"):
            return True, "pong"
        if data.startswith((b"-NOAUTH", b"-WRONGPASS")):
            return True, "pong_auth_required"
        return False, data[:64].decode("utf-8", errors="replace")
    except Exception as e:
        return False, str(e)
    finally:
        try:
            s.close()
        except Exception:
            pass


def check_stack_health(config: "AgentConfig", *, include_slow_probes: bool = True) -> list[dict]:
    """Probe local service health.

    Fast runtime probes (PostgreSQL, Redis, sshd, fail2ban, HTTP) always run.
    Heavy/sudo/static-config probes (nginx -t, docker info, apache, ufw status, TLS expiry)
    run only when ``include_slow_probes=True``.
    """
    incidents, _healthy_keys = probe_stack_health(config, include_slow_probes=include_slow_probes)
    return incidents


def probe_stack_health(config: "AgentConfig", *, include_slow_probes: bool = True) -> tuple[list[dict], list[str]]:
    """Probe local service health and return ``(incidents, healthy_dedup_keys)``."""
    incidents: list[dict] = []
    healthy_dedup_keys: list[str] = []

    monitored = list(getattr(config, "monitored_processes", []) or [])

    if include_slow_probes:
        nginx_enabled = _has_enabled_service(config, {"nginx"}) or _has_monitored_process(monitored, {"nginx"})
        if nginx_enabled:
            nginx_ok = False
            code, out, err = _run_cmd(["nginx", "-t"], timeout_s=6)
            if code == 127:
                logger.info("nginx_health_skipped", reason="nginx_missing")
            elif code == 0:
                nginx_ok = True
            else:
                signals = {"nginx": {"exit_code": code, "stdout": out, "stderr": err}}
                if (
                    _is_permission_denied(err)
                    or _is_permission_denied(out)
                    or _is_read_only_fs_error(err)
                    or _is_read_only_fs_error(out)
                ):
                    nginx_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_nginx_test.sh"
                    sudo_cmd = (["sudo", "-n", nginx_wrapper] if os.path.isfile(nginx_wrapper) else ["sudo", "-n", "nginx", "-t"])
                    sudo_code, sudo_out, sudo_err = _run_cmd(sudo_cmd, timeout_s=10)
                    if sudo_code == 0:
                        nginx_ok = True
                    else:
                        signals["nginx"]["sudo_exit_code"] = sudo_code
                        signals["nginx"]["sudo_stdout"] = sudo_out
                        signals["nginx"]["sudo_stderr"] = sudo_err
                        if (
                            _is_permission_denied(sudo_err)
                            or _is_permission_denied(sudo_out)
                            or _is_read_only_fs_error(sudo_err)
                            or _is_read_only_fs_error(sudo_out)
                        ):
                            _maybe_emit_permission_denied(
                                incidents,
                                key="nginx",
                                process_name="nginx",
                                description="Insufficient privileges to run 'nginx -t' (permission denied).",
                                health_signals=signals,
                            )
                        else:
                            incidents.append(
                                {
                                    "type": "nginx_bad_config",
                                    "severity": "critical",
                                    "status": "unhealthy",
                                    "recommended_incident_severity": "critical",
                                    "process_name": "nginx",
                                    "description": "nginx config test failed (nginx -t).",
                                    "health_signals": signals,
                                }
                            )
                else:
                    incidents.append(
                        {
                            "type": "nginx_bad_config",
                            "severity": "critical",
                            "status": "unhealthy",
                            "recommended_incident_severity": "critical",
                            "process_name": "nginx",
                            "description": "nginx config test failed (nginx -t).",
                            "health_signals": signals,
                        }
                    )
            if nginx_ok:
                healthy_dedup_keys.extend(["nginx_bad_config:nginx", "monitoring_permission_denied:nginx"])

    pg_enabled, pg_ports = _resolve_db_probe_ports(
        config,
        service_types={"postgresql", "postgres"},
        process_names={"postgres", "postgresql"},
        default_port=5432,
    )
    if pg_enabled:
        pg_all_ok = False
        for pg_port in pg_ports:
            is_docker_pg = _is_docker_db_port(
                config,
                service_types={"postgresql", "postgres"},
                port=pg_port,
            )
            if is_docker_pg:
                pg_cmd = ["pg_isready", "-q", "-h", "127.0.0.1", "-p", str(pg_port)]
            else:
                pg_cmd = ["pg_isready", "-q"] if pg_port == 5432 else ["pg_isready", "-q", "-p", str(pg_port)]
            code, _, err = _run_cmd(pg_cmd, timeout_s=4)
            if code == 127:
                logger.info("postgres_health_skipped", reason="pg_isready_missing")
                pg_all_ok = False
                break
            if code != 0 and not is_docker_pg and "not accepting" not in (err or "").lower():
                # Fallback to loopback TCP in case Postgres runs in Docker or without host Unix socket
                tcp_cmd = ["pg_isready", "-q", "-h", "127.0.0.1", "-p", str(pg_port)]
                tcp_code, _, tcp_err = _run_cmd(tcp_cmd, timeout_s=4)
                if tcp_code == 0:
                    code, err = tcp_code, tcp_err
                elif tcp_code not in (127,) and tcp_err:
                    err = tcp_err
            if code == 0:
                pg_all_ok = True
            else:
                pg_all_ok = False
                incidents.append(
                    {
                        "type": "postgres_not_ready",
                        "severity": "critical",
                        "status": "unhealthy",
                        "recommended_incident_severity": "critical",
                        "process_name": "postgresql",
                        "port": pg_port,
                        "description": f"PostgreSQL readiness probe failed on port {pg_port} (pg_isready).",
                        "health_signals": {"postgresql": {"port": pg_port, "exit_code": code, "stderr": err}},
                    }
                )
        if pg_all_ok and not any(i["type"] == "postgres_not_ready" for i in incidents):
            healthy_dedup_keys.append("postgres_not_ready:postgresql")

    redis_enabled, redis_ports = _resolve_db_probe_ports(
        config,
        service_types={"redis", "redis-server"},
        process_names={"redis", "redis-server"},
        default_port=6379,
    )
    if redis_enabled:
        redis_any_ok = False
        for r_port in redis_ports:
            ok, msg = _redis_ping("127.0.0.1", r_port, timeout_s=1.5)
            if ok:
                redis_any_ok = True
            else:
                incidents.append(
                    {
                        "type": "redis_not_responding",
                        "severity": "critical",
                        "status": "unhealthy",
                        "recommended_incident_severity": "critical",
                        "process_name": "redis",
                        "port": r_port,
                        "description": f"Redis did not respond to a local PING probe on port {r_port}.",
                        "health_signals": {"redis": {"port": r_port, "result": msg}},
                    }
                )
        if redis_any_ok and not any(i["type"] == "redis_not_responding" for i in incidents):
            healthy_dedup_keys.append("redis_not_responding:redis")

    if include_slow_probes:
        global _DOCKER_CONSECUTIVE_TIMEOUTS
        docker_enabled = _has_enabled_service(config, {"docker"}) or _has_monitored_process(monitored, {"docker"})
        if docker_enabled:
            docker_cmd = resolve_docker_readonly_command(["info", "--format", "{{.ServerVersion}}"])
            code, out, err = _run_cmd(docker_cmd, timeout_s=8)
            if code == 124:
                logger.info("docker_info_timeout_retry", timeout_s=8)
                code, out, err = _run_cmd(docker_cmd, timeout_s=8)
            if code == 127:
                _DOCKER_CONSECUTIVE_TIMEOUTS = 0
                logger.info("docker_health_skipped", reason="docker_missing")
            elif code == 0:
                _DOCKER_CONSECUTIVE_TIMEOUTS = 0
                healthy_dedup_keys.extend(["docker_daemon_unavailable:docker", "monitoring_permission_denied:docker"])
            else:
                signals = {"docker": {"exit_code": code, "stdout": out, "stderr": err}}
                if _is_permission_denied(err) or _is_permission_denied(out):
                    _DOCKER_CONSECUTIVE_TIMEOUTS = 0
                    _maybe_emit_permission_denied(
                        incidents,
                        key="docker",
                        process_name="docker",
                        description="Insufficient privileges to query Docker daemon (permission denied).",
                        health_signals=signals,
                    )
                elif code == 124:
                    # Do not trigger false-positive docker_daemon_unavailable on a transient
                    # CLI timeout when systemd reports docker.service active.
                    svc_active, svc_text = _systemctl_is_active("docker", timeout_s=3)
                    if svc_active is False:
                        _DOCKER_CONSECUTIVE_TIMEOUTS = 0
                        signals["docker"]["systemctl_status"] = svc_text
                        incidents.append(
                            {
                                "type": "docker_daemon_unavailable",
                                "severity": "critical",
                                "status": "unhealthy",
                                "recommended_incident_severity": "critical",
                                "process_name": "docker",
                                "description": "Docker daemon is inactive and not responding to 'docker info'.",
                                "health_signals": signals,
                            }
                        )
                    else:
                        _DOCKER_CONSECUTIVE_TIMEOUTS += 1
                        logger.warning(
                            "docker_probe_timeout_transient",
                            consecutive=_DOCKER_CONSECUTIVE_TIMEOUTS,
                            threshold=_DOCKER_TIMEOUT_THRESHOLD,
                            systemctl_active=svc_active,
                        )
                        if _DOCKER_CONSECUTIVE_TIMEOUTS >= _DOCKER_TIMEOUT_THRESHOLD:
                            incidents.append(
                                {
                                    "type": "docker_daemon_unavailable",
                                    "severity": "warning",
                                    "status": "unhealthy",
                                    "recommended_incident_severity": "warning",
                                    "process_name": "docker",
                                    "description": "Docker daemon CLI probe timed out repeatedly while service appears active.",
                                    "health_signals": signals,
                                }
                            )
                else:
                    _DOCKER_CONSECUTIVE_TIMEOUTS = 0
                    incidents.append(
                        {
                            "type": "docker_daemon_unavailable",
                            "severity": "critical",
                            "status": "unhealthy",
                            "recommended_incident_severity": "critical",
                            "process_name": "docker",
                            "description": "Docker daemon is not responding to 'docker info'.",
                            "health_signals": signals,
                        }
                    )

        apache_enabled = _has_enabled_service(config, {"apache2"}) or _has_monitored_process(monitored, {"apache2", "httpd"})
        if apache_enabled:
            apache_ok = False
            apache_cmd = ["apachectl", "configtest"]
            code, out, err = _run_cmd(apache_cmd, timeout_s=6)
            if code == 127:
                apache_cmd = ["apache2ctl", "configtest"]
                code, out, err = _run_cmd(apache_cmd, timeout_s=6)
            if code == 127:
                apache_cmd = ["httpd", "-t"]
                code, out, err = _run_cmd(apache_cmd, timeout_s=6)

            if code == 127:
                logger.info("apache_health_skipped", reason="apachectl_missing")
            elif code == 124:
                logger.warning("apache_health_timeout", exit_code=code)
            elif code == 0:
                apache_ok = True
            else:
                signals = {"apache": {"exit_code": code, "stdout": out, "stderr": err}}
                if (
                    _is_permission_denied(err)
                    or _is_permission_denied(out)
                    or _is_read_only_fs_error(err)
                    or _is_read_only_fs_error(out)
                ):
                    apache_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_apache_test.sh"
                    sudo_cmd = (
                        ["sudo", "-n", apache_wrapper]
                        if os.path.isfile(apache_wrapper)
                        else ["sudo", "-n", *apache_cmd]
                    )
                    sudo_code, sudo_out, sudo_err = _run_cmd(sudo_cmd, timeout_s=10)
                    if sudo_code == 0:
                        apache_ok = True
                    elif sudo_code == 124:
                        logger.warning("apache_health_sudo_timeout", exit_code=sudo_code)
                    else:
                        signals["apache"]["sudo_exit_code"] = sudo_code
                        signals["apache"]["sudo_stdout"] = sudo_out
                        signals["apache"]["sudo_stderr"] = sudo_err
                        if (
                            _is_permission_denied(sudo_err)
                            or _is_permission_denied(sudo_out)
                            or _is_read_only_fs_error(sudo_err)
                            or _is_read_only_fs_error(sudo_out)
                        ):
                            _maybe_emit_permission_denied(
                                incidents,
                                key="apache",
                                process_name="apache2",
                                description="Insufficient privileges to run Apache config test (permission denied).",
                                health_signals=signals,
                            )
                        else:
                            incidents.append(
                                {
                                    "type": "apache_bad_config",
                                    "severity": "critical",
                                    "status": "unhealthy",
                                    "recommended_incident_severity": "critical",
                                    "process_name": "apache2",
                                    "description": "Apache config test failed.",
                                    "health_signals": signals,
                                }
                            )
                else:
                    incidents.append(
                        {
                            "type": "apache_bad_config",
                            "severity": "critical",
                            "status": "unhealthy",
                            "recommended_incident_severity": "critical",
                            "process_name": "apache2",
                            "description": "Apache config test failed.",
                            "health_signals": signals,
                        }
                    )
            if apache_ok:
                healthy_dedup_keys.extend(["apache_bad_config:apache2", "monitoring_permission_denied:apache2"])

    sshd_enabled = _has_enabled_service(config, {"sshd"}) or _has_monitored_process(monitored, {"sshd"})
    if sshd_enabled:
        active, text = _systemctl_is_active("ssh", timeout_s=3)
        if active is False:
            active_sshd, text_sshd = _systemctl_is_active("sshd", timeout_s=3)
            if active_sshd is True:
                active, text = True, text_sshd
        if active is False:
            # Ubuntu 24.04 uses socket-activated ssh.socket (ssh.service is inactive until connect).
            active_sock, text_sock = _systemctl_is_active("ssh.socket", timeout_s=3)
            if active_sock is True:
                active, text = True, text_sock
        if active is True:
            healthy_dedup_keys.append("sshd_inactive:sshd")
        elif active is False:
            incidents.append(
                {
                    "type": "sshd_inactive",
                    "severity": "critical",
                    "status": "unhealthy",
                    "recommended_incident_severity": "critical",
                    "process_name": "sshd",
                    "description": "sshd is inactive (systemctl is-active ssh).",
                    "health_signals": {"sshd": {"status": text}},
                }
            )

    fail2ban_enabled = _has_enabled_service(config, {"fail2ban"}) or _has_monitored_process(monitored, {"fail2ban"})
    if fail2ban_enabled:
        active, text = _systemctl_is_active("fail2ban", timeout_s=3)
        if active is True:
            healthy_dedup_keys.append("fail2ban_inactive:fail2ban")
        elif active is False:
            incidents.append(
                {
                    "type": "fail2ban_inactive",
                    "severity": "warning",
                    "status": "unhealthy",
                    "recommended_incident_severity": "warning",
                    "process_name": "fail2ban",
                    "description": "fail2ban is inactive (systemctl is-active fail2ban).",
                    "health_signals": {"fail2ban": {"status": text}},
                }
            )

    if include_slow_probes:
        ufw_enabled = _has_enabled_service(config, {"ufw"}) or _has_monitored_process(monitored, {"ufw"})
        if ufw_enabled:
            ufw_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_ufw.sh"
            active: Optional[bool] = None
            text = ""
            use_wrapper = os.geteuid() != 0 and os.path.isfile(ufw_wrapper)
            if use_wrapper:
                u_code, u_out, u_err = _run_cmd(["sudo", "-n", ufw_wrapper, "status"], timeout_s=10)
                text = (u_out or u_err or "").strip()
                if u_code == 0:
                    lower_out = u_out.lower()
                    if "status: active" in lower_out:
                        active = True
                    elif "status: inactive" in lower_out:
                        active = False
                elif u_code in (120, 124):
                    # AG-30: Do NOT fall back to `systemctl is-active ufw`, because ufw's
                    # systemd unit stays `active (exited)` even when UFW rules are disabled.
                    logger.info("ufw_status_timeout_indeterminate", exit_code=u_code)
                elif _is_permission_denied(u_err) or _is_permission_denied(u_out):
                    _maybe_emit_permission_denied(
                        incidents,
                        key="ufw",
                        process_name="ufw",
                        description="Insufficient privileges to check 'ufw status' via op_ufw.sh (permission denied).",
                        health_signals={"ufw": {"exit_code": u_code, "stdout": u_out, "stderr": u_err}},
                    )
            elif os.geteuid() == 0:
                u_code, u_out, u_err = _run_cmd(["ufw", "status"], timeout_s=10)
                text = (u_out or u_err or "").strip()
                if u_code == 0:
                    lower_out = u_out.lower()
                    if "status: active" in lower_out:
                        active = True
                    elif "status: inactive" in lower_out:
                        active = False
            else:
                logger.info("ufw_health_skipped", reason="no_sudoers_wrapper_non_root")

            if active is True:
                healthy_dedup_keys.extend(["ufw_inactive:ufw", "monitoring_permission_denied:ufw"])
            elif active is False:
                incidents.append(
                    {
                        "type": "ufw_inactive",
                        "severity": "warning",
                        "status": "unhealthy",
                        "recommended_incident_severity": "warning",
                        "process_name": "ufw",
                        "description": "ufw is inactive (ufw status).",
                        "health_signals": {"ufw": {"status": text}},
                    }
                )

        https_enabled, tls_domains = _extract_https_probe_domains(config)
        if https_enabled:
            probe_targets: list[Optional[str]] = list(tls_domains) if tls_domains else [None]
            all_tls_ok = True
            for sni_host in probe_targets:
                if sni_host:
                    days, raw = _tls_cert_days_remaining("127.0.0.1", 443, timeout_s=2.5, sni_host=sni_host)
                else:
                    days, raw = _tls_cert_days_remaining("127.0.0.1", 443, timeout_s=2.5)
                if not isinstance(days, int):
                    all_tls_ok = False
                    logger.info(
                        "tls_cert_probe_failed",
                        port=443,
                        sni_host=sni_host or "default",
                        reason=str(raw)[:200],
                    )
                    continue
                if days <= 7:
                    sev = "critical"
                elif days <= 21:
                    sev = "warning"
                else:
                    sev = ""
                    healthy_dedup_keys.append(
                        f"tls_cert_expiring:{sni_host}" if sni_host else "tls_cert_expiring:443"
                    )

                if sev:
                    all_tls_ok = False
                    inc_payload: dict = {
                        "type": "tls_cert_expiring",
                        "severity": sev,
                        "status": "unhealthy",
                        "recommended_incident_severity": sev,
                        "port": 443,
                        "description": (
                            f"TLS certificate for {sni_host} on 127.0.0.1:443 expires in {days} days."
                            if sni_host
                            else f"TLS certificate on 127.0.0.1:443 expires in {days} days."
                        ),
                        "health_signals": {
                            "tls": {
                                "port": 443,
                                "sni_host": sni_host,
                                "days_remaining": days,
                                "not_after": raw,
                            }
                        },
                    }
                    if sni_host:
                        inc_payload["process_name"] = sni_host
                    incidents.append(inc_payload)
            if all_tls_ok and tls_domains:
                healthy_dedup_keys.append("tls_cert_expiring:443")

    web_ports: list[int] = []
    runtimes = {"node", "python", "php", "ruby", "java", "dotnet", "go"}
    for s in getattr(config, "service_identities", []) or []:
        if not isinstance(s, dict):
            continue
        rt = str(s.get("runtime") or "").lower()
        st = str(s.get("service_type") or "").lower()
        mgr = str(s.get("manager_type") or "").lower()
        # Bridge-network Compose/Docker containers listen internally rather than on 127.0.0.1
        if st in ("docker_compose_service", "docker_container") or mgr in (
            "docker",
            "docker_container",
            "docker_compose",
        ):
            continue
        if rt in runtimes or st.endswith("_app"):
            raw_ports = s.get("ports")
            ports = raw_ports if isinstance(raw_ports, (list, tuple)) else []
            for p in ports:
                try:
                    web_ports.append(int(p))
                except (TypeError, ValueError):
                    continue

    web_ports = sorted(set([p for p in web_ports if 1 <= p <= 65535]))[:10]
    for port in web_ports:
        ok, meta = _http_probe_any_ok(port, paths=["/health", "/api/health", "/status", "/"])
        if ok is True:
            healthy_dedup_keys.append(f"http_service_unhealthy:{port}")
        elif ok is False:
            incidents.append(
                {
                    "type": "http_service_unhealthy",
                    "severity": "warning",
                    "status": "unhealthy",
                    "recommended_incident_severity": "warning",
                    "port": port,
                    "description": f"HTTP service on 127.0.0.1:{port} returned a 5xx response.",
                    "health_signals": {"http": {"port": port, **(meta if isinstance(meta, dict) else {})}},
                }
            )
        elif ok is None and isinstance(meta, dict) and meta.get("error") == "no_http_response":
            from collectors.ports import _is_local_port_listening_proc

            if _is_local_port_listening_proc(port):
                incidents.append(
                    {
                        "type": "http_service_unhealthy",
                        "severity": "warning",
                        "status": "unhealthy",
                        "recommended_incident_severity": "warning",
                        "port": port,
                        "description": f"HTTP service on 127.0.0.1:{port} is listening but timed out on all health probes.",
                        "health_signals": {"http": {"port": port, "error": "http_timeout"}},
                    }
                )

    return incidents, list(dict.fromkeys(healthy_dedup_keys))
