"""
Logxal Agent — Isolated Open-Source Deployment Runner (Phase 2)

Replaces host-Nginx file edits and fragile per-language Dockerfile generators with:
1. Managed Caddy Docker Proxy + read-only Docker Socket Proxy on `logxal-net`
2. Railpack + Docker BuildKit (plus native Dockerfile & docker-compose pass-through)
3. BuildKit --secret mounts (secrets never baked into ENV/ARG image layers; 0600 shredded in finally)
4. Zero-downtime Blue/Green container cutover (failed candidate NEVER tears down healthy active slot)
5. Last-3-images retention enabling <10s local image rollbacks

Security invariants:
- Strictly shell=False (`asyncio.create_subprocess_exec`)
- All paths canonicalized under `/opt/logxal-apps/` or `/opt/logxal-proxy/`
- Structured JSON job schema validated before executing any Docker command
"""

from __future__ import annotations

import asyncio
import codecs
import json
import os
import re
import shutil
import socket
import ssl
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Optional
from urllib.request import Request, urlopen

from executor.runner import CommandResult, SAFE_ENV, atomic_write_text
from utils.backup_crypto import shred_file_nofollow
from utils.logger import get_logger
from utils.redactor import scrub_secrets

logger = get_logger("executor.deploy_runner")

PROXY_DIR = "/opt/logxal-proxy"
APPS_ROOT = "/opt/logxal-apps"
INGRESS_NETWORK = "logxal-net"
CONTROL_NETWORK = "logxal-proxy-ctrl"

# Pinned container images (zero :latest tags on runtime proxy components)
SOCKET_PROXY_IMAGE = "tecnativa/docker-socket-proxy:0.3.0"
CADDY_PROXY_IMAGE = "lucaslorentz/caddy-docker-proxy:2.9.2-alpine"
RAILPACK_CLI_VERSION = "v0.44.0"
RAILPACK_IMAGE = os.environ.get("LOGXAL_RAILPACK_IMAGE", "")
RAILPACK_FRONTEND_SYNTAX = os.environ.get(
    "LOGXAL_RAILPACK_FRONTEND_SYNTAX",
    f"ghcr.io/railwayapp/railpack-frontend:{RAILPACK_CLI_VERSION}",
)

_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,98}[a-z0-9]$|^[a-z0-9]$")
_IMAGE_TAG_RE = re.compile(r"^logxal/[a-z0-9-]+:[a-zA-Z0-9._-]{1,120}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_MEM_LIMIT_RE = re.compile(r"^\d+[mMgG]$")
_TLS_EMAIL_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_NODE_OPTIONS_RE = re.compile(r"^--max-old-space-size=\d{2,5}$")
_HEALTHCHECK_PATH_RE = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*$")
_COMPOSE_SVC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ROUTE_PATH_RE = re.compile(r"^/[A-Za-z0-9._/*-]{0,120}$")
_PREVIEW_DOMAIN_SUFFIXES = (".sslip.io", ".nip.io", ".xip.io")
_LOOPBACK_PORT_MIN = 20000
_LOOPBACK_PORT_MAX = 29999
_DEPLOY_OUTPUT_TAIL_CAP_BYTES = 64 * 1024
_PUBLIC_BUILD_ARG_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "NUXT_PUBLIC_")
_DANGEROUS_CAPS = {
    "ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE",
    "DAC_READ_SEARCH", "DAC_OVERRIDE", "SYS_RAWIO", "SYS_CHROOT",
    "SYS_BOOT", "BPF", "PERFMON", "NET_RAW", "MAC_ADMIN", "MAC_OVERRIDE",
    "AUDIT_CONTROL", "CHECKPOINT_RESTORE",
}
_FORBIDDEN_COMPOSE_TOP_KEYS = {"secrets", "configs", "include"}
_FORBIDDEN_COMPOSE_SERVICE_KEYS = {
    "secrets", "configs", "env_file", "extends", "volumes_from", "extra_hosts",
    "sysctls", "cgroup_parent",
}
_FORBIDDEN_BIND_PREFIXES = (
    "/var/run/docker.sock", "/etc", "/root", "/proc", "/sys", "/dev",
    "/bin", "/sbin", "/usr", "/var/log", "/boot", "/lib", "/lib64",
)

RETAIN_IMAGE_COUNT = 3


def _extract_public_build_env_args(env_file_content: Optional[str]) -> list[tuple[str, str]]:
    """Extract non-secret frontend build-time public variables (NEXT_PUBLIC_*, VITE_*, etc.)."""
    if not env_file_content:
        return []
    out: list[tuple[str, str]] = []
    for raw_line in env_file_content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if not key.startswith(_PUBLIC_BUILD_ARG_PREFIXES):
            continue
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        v = val.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1].replace('\\"', '"').replace("\\n", "\n")
        if "\x00" not in v and "\n" not in v:
            out.append((key, v))
    return out


def render_proxy_compose_yaml() -> str:
    """Render hardened `/opt/logxal-proxy/docker-compose.yml` for Caddy + :ro Socket Proxy."""
    return f"""services:
  logxal-socket-proxy:
    image: {SOCKET_PROXY_IMAGE}
    container_name: logxal-socket-proxy
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /run
      - /tmp
    cap_drop:
      - ALL
    mem_limit: 32m
    pids_limit: 64
    environment:
      CONTAINERS: "1"
      NETWORKS: "1"
      EVENTS: "1"
      POST: "0"
      SERVICES: "0"
      TASKS: "0"
      VOLUMES: "0"
      EXEC: "0"
      AUTH: "0"
      SECRETS: "0"
      SWARM: "0"
      SYSTEM: "0"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks:
      - {CONTROL_NETWORK}

  logxal-caddy:
    image: {CADDY_PROXY_IMAGE}
    container_name: logxal-caddy
    restart: unless-stopped
    depends_on:
      - logxal-socket-proxy
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    mem_limit: 128m
    pids_limit: 128
    environment:
      DOCKER_HOST: tcp://logxal-socket-proxy:2375
      CADDY_INGRESS_NETWORKS: {INGRESS_NETWORK}
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - caddy_data:/data
      - caddy_config:/config
    networks:
      - {CONTROL_NETWORK}
      - {INGRESS_NETWORK}

volumes:
  caddy_data:
  caddy_config:

networks:
  {CONTROL_NETWORK}:
    internal: true
  {INGRESS_NETWORK}:
    external: true
"""


def validate_app_name(app_name: str) -> str:
    cleaned = (app_name or "").strip().lower()
    if not cleaned or not _APP_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid app_name: {app_name!r}")
    return cleaned


def validate_app_root(app_root: str) -> str:
    real_base = os.path.realpath(APPS_ROOT)
    real_target = os.path.realpath(app_root)
    if real_target != real_base and not real_target.startswith(real_base + os.sep):
        raise ValueError(f"app_root escapes {APPS_ROOT}: {app_root!r}")
    return real_target


def validate_image_tag(image_tag: str) -> str:
    cleaned = (image_tag or "").strip()
    if not _IMAGE_TAG_RE.match(cleaned):
        raise ValueError(f"Invalid image_tag: {image_tag!r}")
    return cleaned


def validate_route_host(host: Optional[str]) -> Optional[str]:
    if not host:
        return None
    cleaned = host.strip().lower().rstrip(".")
    if not _DOMAIN_RE.match(cleaned):
        raise ValueError(f"Invalid route host: {host!r}")
    if cleaned in {"logxal.com", "logxal.io"} or cleaned.endswith(".logxal.com") or cleaned.endswith(".logxal.io"):
        raise ValueError(f"Forbidden route host: {host!r}")
    return cleaned


def validate_tls_email(email: Optional[str]) -> Optional[str]:
    if not email:
        return None
    cleaned = str(email).strip()
    if not cleaned:
        return None
    if any(c in cleaned for c in ("\n", "\r", " ", "{", "}", ";")) or not _TLS_EMAIL_RE.match(cleaned):
        raise ValueError(f"Invalid tls_email: {email!r}")
    return cleaned


def validate_node_options(node_options: Optional[str]) -> Optional[str]:
    if not node_options:
        return None
    cleaned = str(node_options).strip()
    if not cleaned:
        return None
    if not _NODE_OPTIONS_RE.match(cleaned):
        raise ValueError(f"Invalid node_options: {node_options!r}")
    return cleaned


def validate_healthcheck_path(path: Optional[str]) -> str:
    cleaned = str(path or "/").strip() or "/"
    if not cleaned.startswith("/"):
        cleaned = f"/{cleaned}"
    if any(c in cleaned for c in ("\n", "\r", " ", "\t", "{", "}", ";")) or not _HEALTHCHECK_PATH_RE.match(cleaned):
        raise ValueError(f"Invalid healthcheck_path: {path!r}")
    return cleaned


def _find_compose_file(app_root: str) -> Optional[str]:
    for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        candidate = os.path.join(app_root, name)
        if os.path.isfile(candidate):
            return candidate
    return None


def detect_build_mode(app_root: str, stack_type: str = "") -> str:
    """Select build strategy requiring explicit stack_type=='docker_compose' for compose files."""
    if stack_type == "docker_compose":
        for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
            if os.path.isfile(os.path.join(app_root, name)):
                return "compose"
    if os.path.isfile(os.path.join(app_root, "Dockerfile")):
        return "dockerfile"
    return "railpack"


def _validate_bind_source(source: str, app_root: str) -> None:
    clean = (source or "").strip()
    if not clean:
        return
    if "\x00" in clean or clean == "/" or ".." in clean.split("/"):
        raise ValueError(f"Unsafe host bind mount in compose file: {source!r}")
    norm_app = os.path.realpath(app_root)
    if clean.startswith("/"):
        norm = os.path.realpath(clean)
    elif clean.startswith(".") or "/" in clean:
        norm = os.path.realpath(os.path.join(norm_app, clean))
    else:
        return
    if any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_BIND_PREFIXES):
        raise ValueError(f"Forbidden host path bind mount in compose file: {source!r}")
    if norm != norm_app and not norm.startswith(norm_app + "/"):
        raise ValueError(f"Host bind mount escapes app_root in compose file: {source!r}")


def _is_forbidden_control_network(net_name: str) -> bool:
    low = (net_name or "").strip().lower()
    return (
        low == CONTROL_NETWORK
        or "proxy-ctrl" in low
        or "socket-proxy" in low
        or low == "host"
    )


def _validate_compose_structure(
    parsed: dict,
    app_root: str,
    *,
    allow_caddy_labels: bool = True,
) -> None:
    if not isinstance(parsed, dict):
        raise ValueError("Compose document must be a mapping")
    for forbidden_top in _FORBIDDEN_COMPOSE_TOP_KEYS:
        if parsed.get(forbidden_top):
            raise ValueError(f"Compose file forbids top-level '{forbidden_top}' directive")

    top_volumes = parsed.get("volumes")
    if isinstance(top_volumes, dict):
        for vol_name, vol_def in top_volumes.items():
            if not isinstance(vol_def, dict):
                continue
            d_opts = vol_def.get("driver_opts")
            if isinstance(d_opts, dict):
                dev = str(d_opts.get("device") or "").strip()
                opt_o = str(d_opts.get("o") or "").lower()
                if dev or "bind" in opt_o or str(d_opts.get("type") or "").lower() == "none":
                    if dev:
                        _validate_bind_source(dev, app_root)
                    else:
                        raise ValueError(f"Compose volume '{vol_name}' forbids bind driver_opts")

    top_nets = parsed.get("networks")
    if isinstance(top_nets, dict):
        for net_key, net_def in top_nets.items():
            ext_name = net_def.get("name") if isinstance(net_def, dict) else None
            if _is_forbidden_control_network(str(net_key)) or (ext_name and _is_forbidden_control_network(str(ext_name))):
                raise ValueError(f"Compose file forbids control/host network '{net_key}'")

    services = parsed.get("services")
    if not isinstance(services, dict):
        return
    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            raise ValueError(f"Compose service '{svc_name}' forbids privileged=true")
        for f_key in _FORBIDDEN_COMPOSE_SERVICE_KEYS:
            if svc.get(f_key):
                raise ValueError(f"Compose service '{svc_name}' forbids '{f_key}' directive")
        for ns_key in ("network_mode", "pid", "ipc", "uts", "userns_mode", "cgroup"):
            val = str(svc.get(ns_key) or "").strip().lower()
            if val == "host" or val.startswith("container:"):
                raise ValueError(f"Compose service '{svc_name}' forbids {ns_key}={val}")
        if svc.get("devices"):
            raise ValueError(f"Compose service '{svc_name}' forbids host devices passthrough")
        for cap in svc.get("cap_add") or []:
            norm_cap = str(cap).strip().upper()
            if norm_cap.startswith("CAP_"):
                norm_cap = norm_cap[4:]
            if norm_cap in _DANGEROUS_CAPS:
                raise ValueError(f"Compose service '{svc_name}' forbids capability {cap}")
        for sec in svc.get("security_opt") or []:
            low = str(sec).strip().lower()
            if any(tok in low for tok in ("unconfined", "label:disable", "label=disable")):
                raise ValueError(f"Compose service '{svc_name}' forbids security_opt {sec}")
        build_cfg = svc.get("build")
        if isinstance(build_cfg, str):
            _validate_bind_source(build_cfg, app_root)
        elif isinstance(build_cfg, dict):
            if build_cfg.get("privileged") is True:
                raise ValueError(f"Compose service '{svc_name}' forbids build.privileged=true")
            if str(build_cfg.get("network") or "").strip().lower() == "host":
                raise ValueError(f"Compose service '{svc_name}' forbids build.network=host")
            if build_cfg.get("additional_contexts"):
                raise ValueError(f"Compose service '{svc_name}' forbids build.additional_contexts")
            if build_cfg.get("secrets"):
                raise ValueError(f"Compose service '{svc_name}' forbids build.secrets")
            ctx_val = str(build_cfg.get("context") or "").strip()
            if ctx_val:
                _validate_bind_source(ctx_val, app_root)
            df_val = str(build_cfg.get("dockerfile") or "").strip()
            if df_val and (df_val.startswith("/") or ".." in df_val.split("/")):
                _validate_bind_source(df_val, app_root)
        svc_nets = svc.get("networks")
        if isinstance(svc_nets, list):
            for n in svc_nets:
                if _is_forbidden_control_network(str(n)):
                    raise ValueError(f"Compose service '{svc_name}' forbids network '{n}'")
        elif isinstance(svc_nets, dict):
            for n in svc_nets:
                if _is_forbidden_control_network(str(n)):
                    raise ValueError(f"Compose service '{svc_name}' forbids network '{n}'")
        if not allow_caddy_labels:
            labels = svc.get("labels")
            if isinstance(labels, dict):
                if any(str(k).strip().lower() == "caddy" or str(k).strip().lower().startswith("caddy.") for k in labels):
                    raise ValueError(f"Compose service '{svc_name}' cannot set reserved Caddy proxy labels")
            elif isinstance(labels, list):
                if any(str(item).strip().lower().startswith(("caddy=", "caddy.")) for item in labels):
                    raise ValueError(f"Compose service '{svc_name}' cannot set reserved Caddy proxy labels")
        for vol in svc.get("volumes") or []:
            if isinstance(vol, dict):
                if any("$" in str(vol.get(k) or "") for k in ("type", "source", "target", "read_only")):
                    raise ValueError(f"Compose service '{svc_name}' forbids variable interpolation in volume entry")
                v_type = str(vol.get("type") or "").strip().lower()
                if v_type == "bind" and vol.get("source"):
                    _validate_bind_source(str(vol["source"]), app_root)
                elif isinstance(vol.get("volume"), dict) and vol["volume"].get("nocopy") is False:
                    pass
                elif vol.get("driver_opts"):
                    raise ValueError(f"Compose service '{svc_name}' forbids volume driver_opts")
            elif isinstance(vol, str):
                if "$" in vol:
                    raise ValueError(f"Compose service '{svc_name}' forbids variable interpolation in volume entry")
                if ":" in vol:
                    src = vol.split(":", 1)[0].strip()
                    if src.startswith("/") or src.startswith(".") or "/" in src or ".." in src:
                        _validate_bind_source(src, app_root)


async def _validate_compose_file_security(
    compose_path: str,
    app_root: str,
    *,
    allow_caddy_labels: bool = True,
) -> None:
    """Validate Compose YAML against container-escape, secret-read, and host-root directives (fail-closed)."""
    def _read_compose() -> str:
        with open(compose_path, "r", encoding="utf-8") as fh:
            return fh.read()

    raw_text = await asyncio.to_thread(_read_compose)

    # Static fast-fail screen covering privilege escalation and host bind patterns
    low_lines = raw_text.lower()
    if "/var/run/docker.sock" in low_lines or "docker.sock" in low_lines:
        raise ValueError("Compose file references forbidden Docker socket")
    for line in raw_text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        low = stripped.lower()
        if re.match(r"^privileged\s*:\s*true\b", low):
            raise ValueError("Compose file forbids privileged: true")
        if re.match(r"^(network_mode|pid|ipc|uts|userns_mode|cgroup)\s*:\s*['\"]?host\b", low):
            raise ValueError(f"Compose file forbids host namespace directive: {stripped}")
        if re.match(r"^devices\s*:", low):
            raise ValueError("Compose file forbids host devices mapping")
        vol_match = re.match(r"^-\s*['\"]?([^:'\"\s][^:'\"]*):[^/]*", stripped)
        if vol_match:
            src = vol_match.group(1).strip()
            if src.startswith("/") or src.startswith(".") or "/" in src or ".." in src:
                _validate_bind_source(src, app_root)
        upper = stripped.upper()
        for cap in _DANGEROUS_CAPS:
            if re.search(rf"(?:^|[^A-Z0-9])(?:CAP_)?{cap}\b", upper) and ("cap" in low_lines):
                raise ValueError(f"Compose file forbids dangerous Linux capability: {cap}")

    yaml_ast_ok = False
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(raw_text)
        if isinstance(loaded, dict):
            _validate_compose_structure(loaded, app_root, allow_caddy_labels=allow_caddy_labels)
            yaml_ast_ok = True
    except ImportError:
        yaml_ast_ok = False
    except Exception as exc:
        if isinstance(exc, ValueError):
            raise
        raise ValueError(f"Invalid Compose YAML: {exc}")

    compose_ast_ok = False
    if shutil.which("docker"):
        try:
            rc_cfg, cfg_out, _cfg_err = await _run_exec_split(
                ["docker", "compose", "-f", compose_path, "config", "--format", "json"],
                cwd=app_root,
                timeout=20,
            )
        except OSError:
            rc_cfg, cfg_out = 1, ""
        if rc_cfg == 0 and cfg_out.strip().startswith("{"):
            try:
                parsed_ast = json.loads(cfg_out)
                _validate_compose_structure(parsed_ast, app_root, allow_caddy_labels=allow_caddy_labels)
                compose_ast_ok = True
            except json.JSONDecodeError:
                pass
            except ValueError:
                raise

    if not yaml_ast_ok and not compose_ast_ok:
        raise ValueError("Compose security validation failed: unable to parse YAML/Compose AST")


async def _write_validated_compose_file(
    compose_path: str,
    compose_content: str,
    app_root: str,
    *,
    allow_caddy_labels: bool = True,
) -> None:
    """Stage compose content in a 0600 temp file, validate security, then atomically replace target."""
    os.makedirs(os.path.dirname(compose_path) or app_root, exist_ok=True)
    def _stage_and_write() -> str:
        old_umask = os.umask(0o077)
        try:
            fd, s_path = tempfile.mkstemp(
                prefix=".logxal_cmp_stage_",
                suffix=".yml",
                dir=os.path.dirname(compose_path) or app_root,
            )
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(compose_content)
            return s_path
        finally:
            os.umask(old_umask)

    staged_path: Optional[str] = None
    staged_path = await asyncio.to_thread(_stage_and_write)

    try:
        await _validate_compose_file_security(
            staged_path,
            app_root,
            allow_caddy_labels=allow_caddy_labels,
        )
        os.replace(staged_path, compose_path)
        staged_path = None
    finally:
        if staged_path and os.path.lexists(staged_path):
            try:
                os.unlink(staged_path)
            except OSError:
                pass


_DEPLOY_SCOPED_EXEC_PREFIX: Optional[list[str]] = None
_DEPLOY_DOCKER_WRAPPER_PREFIX: Optional[list[str]] = None
_LOOPBACK_ALLOC_LOCK: Optional[asyncio.Lock] = None


def _get_loopback_alloc_lock() -> asyncio.Lock:
    global _LOOPBACK_ALLOC_LOCK
    if _LOOPBACK_ALLOC_LOCK is None:
        _LOOPBACK_ALLOC_LOCK = asyncio.Lock()
    return _LOOPBACK_ALLOC_LOCK


async def _probe_wrapper_async(cmd: list[str], timeout: float = 4.0) -> bool:
    """Non-blocking wrapper availability probe for asyncio deploy execution (AG-07)."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=SAFE_ENV.copy(),
        )
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
            return proc.returncode == 0
        except asyncio.TimeoutError:
            await _safe_terminate_proc(proc)
            return False
    except Exception:
        return False


def _should_skip_wrapper_probe() -> bool:
    if os.name != "posix" or not os.path.exists("/run/systemd/system"):
        return True
    try:
        if os.geteuid() == 0:
            return True
    except Exception:
        pass
    return False


def _candidate_wrapper_paths(script_name: str) -> tuple[str, str]:
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return (
        f"/opt/logxal/logxal-agent/sudoers-ops/{script_name}",
        os.path.join(base_dir, "sudoers-ops", script_name),
    )


async def _resolve_docker_deploy_prefix_async() -> list[str]:
    """Async variant of `_resolve_docker_deploy_prefix` (non-blocking probe, AG-07)."""
    global _DEPLOY_DOCKER_WRAPPER_PREFIX
    if _DEPLOY_DOCKER_WRAPPER_PREFIX is not None:
        return _DEPLOY_DOCKER_WRAPPER_PREFIX

    if _should_skip_wrapper_probe():
        _DEPLOY_DOCKER_WRAPPER_PREFIX = []
        return _DEPLOY_DOCKER_WRAPPER_PREFIX

    for cand in _candidate_wrapper_paths("op_docker_deploy.sh"):
        if os.path.isfile(cand) and await _probe_wrapper_async(["sudo", "-n", cand, "--version"]):
            _DEPLOY_DOCKER_WRAPPER_PREFIX = ["sudo", "-n", cand]
            return _DEPLOY_DOCKER_WRAPPER_PREFIX
    _DEPLOY_DOCKER_WRAPPER_PREFIX = []
    return _DEPLOY_DOCKER_WRAPPER_PREFIX


async def _resolve_deploy_scoped_prefix_async() -> list[str]:
    """Async variant of `_resolve_deploy_scoped_prefix` (non-blocking probe, AG-07)."""
    global _DEPLOY_SCOPED_EXEC_PREFIX
    if _DEPLOY_SCOPED_EXEC_PREFIX is not None:
        return _DEPLOY_SCOPED_EXEC_PREFIX

    if _should_skip_wrapper_probe():
        _DEPLOY_SCOPED_EXEC_PREFIX = []
        return _DEPLOY_SCOPED_EXEC_PREFIX

    for cand in _candidate_wrapper_paths("op_scoped_exec.sh"):
        if os.path.isfile(cand) and await _probe_wrapper_async(["sudo", "-n", cand, "git", "--version"]):
            _DEPLOY_SCOPED_EXEC_PREFIX = ["sudo", "-n", cand]
            return _DEPLOY_SCOPED_EXEC_PREFIX
    _DEPLOY_SCOPED_EXEC_PREFIX = []
    return _DEPLOY_SCOPED_EXEC_PREFIX


_SPLIT_STREAM_CAP_BYTES = 262_144


async def _wrap_for_cgroup_escape_async(
    args: list[str],
    *,
    unit_name: Optional[str] = None,
) -> list[str]:
    if not args:
        return args
    base = os.path.basename(args[0])
    if base == "docker":
        docker_prefix = await _resolve_docker_deploy_prefix_async()
        if docker_prefix:
            eff_unit = (
                f"{unit_name[:-6]}.service"
                if (unit_name and unit_name.endswith(".scope"))
                else unit_name
            )
            unit_flag = [f"--unit={eff_unit}"] if eff_unit else []
            return [*docker_prefix, *unit_flag, *args[1:]]
    elif base in ("git", "railpack"):
        prefix = await _resolve_deploy_scoped_prefix_async()
        if prefix:
            unit_flag = [f"--unit={unit_name}"] if unit_name else []
            return [*prefix, *unit_flag, *args]
    return args


async def _stop_deploy_job_unit(unit_name: Optional[str]) -> None:
    """Stop a timed-out or cancelled transient systemd unit via op_scoped_exec.sh."""
    if not unit_name or not os.path.exists("/run/systemd/system"):
        return
    scoped_prefix = await _resolve_deploy_scoped_prefix_async()
    if not scoped_prefix:
        for cand in _candidate_wrapper_paths("op_scoped_exec.sh"):
            if os.path.isfile(cand):
                scoped_prefix = ["sudo", "-n", cand]
                break
    if not scoped_prefix:
        return
    try:
        stop_proc = await asyncio.create_subprocess_exec(
            *scoped_prefix,
            "--stop-unit",
            unit_name,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=SAFE_ENV.copy(),
        )
        await asyncio.wait_for(stop_proc.wait(), timeout=5.0)
    except Exception:
        pass


async def _drain_stream_bounded(
    stream: Optional[asyncio.StreamReader],
    max_bytes: int = _SPLIT_STREAM_CAP_BYTES,
) -> str:
    """Read an async pipe keeping at most the trailing `max_bytes` UTF-8 bytes."""
    if stream is None:
        return ""
    buf = bytearray()
    while True:
        chunk = await stream.read(8192)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_bytes:
            del buf[: len(buf) - max_bytes]
    return bytes(buf).decode("utf-8", errors="replace")


async def _safe_terminate_proc(proc: asyncio.subprocess.Process) -> None:
    if proc.returncode is not None:
        return
    try:
        proc.terminate()
    except (ProcessLookupError, PermissionError):
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=5.0)
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except (ProcessLookupError, PermissionError):
            pass


async def _run_exec_split(
    args: list[str],
    *,
    cwd: Optional[str] = None,
    timeout: int = 30,
    extra_env: Optional[dict[str, str]] = None,
) -> tuple[int, str, str]:
    """Run a subprocess with separated, 256 KiB bounded stdout and stderr."""
    env = SAFE_ENV.copy()
    if os.path.isdir("/var/lib/logxal/tmp"):
        env["TMPDIR"] = "/var/lib/logxal/tmp"
    if extra_env:
        env.update(extra_env)

    base_cmd = os.path.basename(args[0]) if args else ""
    unit_ext = "service" if base_cmd == "docker" else "scope"
    unit_name = f"logxal-job-{uuid.uuid4().hex[:12]}.{unit_ext}" if os.path.exists("/run/systemd/system") else None
    exec_args = await _wrap_for_cgroup_escape_async(list(args), unit_name=unit_name)
    used_unit = next((tok.split("=", 1)[1] for tok in exec_args if tok.startswith("--unit=logxal-job-")), None)
    proc = await asyncio.create_subprocess_exec(
        *exec_args,
        cwd=cwd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=env,
    )
    drain_task = asyncio.gather(
        _drain_stream_bounded(proc.stdout),
        _drain_stream_bounded(proc.stderr),
        proc.wait(),
    )
    try:
        out_text, err_text, rc = await asyncio.wait_for(drain_task, timeout=timeout)
    except asyncio.TimeoutError:
        await _safe_terminate_proc(proc)
        await _stop_deploy_job_unit(used_unit)
        if not drain_task.done():
            drain_task.cancel()
            try:
                await drain_task
            except (asyncio.CancelledError, Exception):
                pass
        return -1, "", f"Command timed out after {timeout}s"
    except asyncio.CancelledError:
        await _safe_terminate_proc(proc)
        await _stop_deploy_job_unit(used_unit)
        if not drain_task.done():
            drain_task.cancel()
            try:
                await drain_task
            except (asyncio.CancelledError, Exception):
                pass
        raise
    return (
        rc or 0,
        scrub_secrets(out_text),
        scrub_secrets(err_text),
    )


async def _run_exec(
    args: list[str],
    *,
    cwd: Optional[str] = None,
    timeout: int = 600,
    extra_env: Optional[dict[str, str]] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
    cancel_event: Optional[asyncio.Event] = None,
) -> tuple[int, str]:
    """Run a subprocess with shell=False, scoped cgroup escape, bounded tail, and incremental UTF-8."""
    env = SAFE_ENV.copy()
    if os.path.isdir("/var/lib/logxal/tmp"):
        env["TMPDIR"] = "/var/lib/logxal/tmp"
    if extra_env:
        env.update(extra_env)

    base_cmd = os.path.basename(args[0]) if args else ""
    unit_ext = "service" if base_cmd == "docker" else "scope"
    unit_name = f"logxal-job-{uuid.uuid4().hex[:12]}.{unit_ext}" if os.path.exists("/run/systemd/system") else None
    exec_args = await _wrap_for_cgroup_escape_async(list(args), unit_name=unit_name)
    used_unit = next((tok.split("=", 1)[1] for tok in exec_args if tok.startswith("--unit=logxal-job-")), None)
    proc = await asyncio.create_subprocess_exec(
        *exec_args,
        cwd=cwd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )
    chunks: list[str] = []
    chunks_bytes = 0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    pending_log: list[str] = []
    pending_log_bytes = 0
    last_log_flush = time.monotonic()
    _LOG_FLUSH_INTERVAL_S = 0.45
    _LOG_FLUSH_BYTES = 16384
    if proc.stdout is None:
        raise RuntimeError("Command stdout pipe missing")
    start = time.monotonic()

    def _append_tail(txt: str) -> None:
        nonlocal chunks_bytes
        if not txt:
            return
        chunks.append(txt)
        chunks_bytes += len(txt.encode("utf-8", errors="replace"))
        while chunks_bytes > _DEPLOY_OUTPUT_TAIL_CAP_BYTES and len(chunks) > 1:
            removed = chunks.pop(0)
            chunks_bytes -= len(removed.encode("utf-8", errors="replace"))

    async def _flush_log(*, force: bool = False) -> None:
        nonlocal pending_log_bytes, last_log_flush
        if on_log is None or not pending_log:
            return
        now = time.monotonic()
        if not force and pending_log_bytes < _LOG_FLUSH_BYTES and (now - last_log_flush) < _LOG_FLUSH_INTERVAL_S:
            return
        payload_txt = scrub_secrets("".join(pending_log))
        pending_log.clear()
        pending_log_bytes = 0
        last_log_flush = now
        try:
            await on_log(payload_txt)
        except Exception:
            pass

    def _queue_log(txt: str) -> None:
        nonlocal pending_log_bytes
        if not txt or on_log is None:
            return
        pending_log.append(txt)
        pending_log_bytes += len(txt.encode("utf-8", errors="replace"))

    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                await _safe_terminate_proc(proc)
                await _stop_deploy_job_unit(used_unit)
                flushed = decoder.decode(b"", final=True)
                _append_tail(flushed)
                _queue_log(flushed)
                await _flush_log(force=True)
                return -1, "".join(chunks) + "\nDeployment cancelled by operator."

            rem = timeout - (time.monotonic() - start)
            if rem <= 0:
                await _safe_terminate_proc(proc)
                await _stop_deploy_job_unit(used_unit)
                flushed = decoder.decode(b"", final=True)
                _append_tail(flushed)
                _queue_log(flushed)
                await _flush_log(force=True)
                return -1, "".join(chunks) + f"\nCommand timed out after {timeout}s"

            try:
                raw = await asyncio.wait_for(proc.stdout.read(4096), timeout=min(0.5, rem))
            except asyncio.TimeoutError:
                await _flush_log(force=False)
                # Idle pause in stdout must NOT break the loop or deadlock proc.wait()
                continue
            if not raw:
                flushed = decoder.decode(b"", final=True)
                _append_tail(flushed)
                _queue_log(flushed)
                await _flush_log(force=True)
                break
            text = decoder.decode(raw, final=False)
            _append_tail(text)
            _queue_log(text)
            await _flush_log(force=False)
    except asyncio.CancelledError:
        await _safe_terminate_proc(proc)
        await _stop_deploy_job_unit(used_unit)
        raise

    rc = await proc.wait()
    return rc, scrub_secrets("".join(chunks))


def _shred_file(path: Optional[str]) -> None:
    """Overwrite in bounded chunks and unlink temporary secret file without following symlinks."""
    shred_file_nofollow(path)


def _write_secure_temp_file(content: str, prefix: str = "logxal_sec_") -> str:
    """Create a 0600 temporary file under isolated TMPDIR."""
    tmp_dir = "/var/lib/logxal/tmp" if os.path.isdir("/var/lib/logxal/tmp") else tempfile.gettempdir()
    old_umask = os.umask(0o077)
    try:
        fd, path = tempfile.mkstemp(prefix=prefix, dir=tmp_dir)
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path
    finally:
        os.umask(old_umask)


async def detect_host_port_80_443_owner() -> str:
    """Preflight check for existing host nginx/caddy holding ports 80/443.

    Returns: 'caddy_docker' | 'nginx_host' | 'caddy_host' | 'free' | 'other_busy'
    """
    out = ""
    rc = -1
    op_ports = "/opt/logxal/logxal-agent/sudoers-ops/op_ports.sh"
    if os.path.isfile(op_ports):
        rc, out = await _run_exec(["sudo", "-n", op_ports], timeout=10)
    if rc != 0:
        rc, out = await _run_exec(["ss", "-ltnp"], timeout=10)

    if rc == 0:
        port_lines = [
            ln for ln in out.splitlines()
            if re.search(r":(80|443)(?:\s|$)", ln)
        ]
        if not port_lines:
            return "free"
        joined = "\n".join(port_lines).lower()
        if "docker-proxy" in joined or "logxal-caddy" in joined:
            if os.path.isfile(os.path.join(PROXY_DIR, "docker-compose.yml")):
                return "caddy_docker"
        if "nginx" in joined or os.path.isfile("/run/nginx.pid"):
            return "nginx_host"
        if "caddy" in joined or os.path.isfile("/run/caddy.pid"):
            return "caddy_host"
        return "other_busy"

    # Fallback socket probe if ss is absent
    for port in (80, 443):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                if os.path.isfile(os.path.join(PROXY_DIR, "docker-compose.yml")):
                    return "caddy_docker"
                if os.path.isfile("/run/nginx.pid"):
                    return "nginx_host"
                if os.path.isfile("/run/caddy.pid"):
                    return "caddy_host"
                return "other_busy"
    return "free"


async def bootstrap_proxy(
    *,
    tls_email: Optional[str] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    """Ensure managed Caddy Docker Proxy + :ro Socket Proxy on fresh VPS without colliding with host proxies."""
    _ = tls_email  # Accepted for caller compatibility
    owner = await detect_host_port_80_443_owner()
    if owner in {"nginx_host", "caddy_host"}:
        return {
            "detected_proxy": owner,
            "bootstrapped": False,
            "message": f"Existing host proxy ({owner}) owns :80/:443; preserving host reverse proxy.",
        }
    if owner == "other_busy":
        return {
            "detected_proxy": "other_busy",
            "bootstrapped": False,
            "message": "Another service owns :80/:443 on this VPS; skipping managed Caddy container.",
        }

    # Ensure external ingress network exists
    await _run_exec(["docker", "network", "create", INGRESS_NETWORK], timeout=20)

    os.makedirs(PROXY_DIR, mode=0o751, exist_ok=True)
    os.makedirs(os.path.join(PROXY_DIR, "acme"), mode=0o755, exist_ok=True)
    try:
        os.chmod(PROXY_DIR, 0o751)  # nosec B103  # noqa: S103
    except OSError:
        pass
    compose_path = os.path.join(PROXY_DIR, "docker-compose.yml")
    atomic_write_text(compose_path, render_proxy_compose_yaml(), mode=0o640)

    rc, out = await _run_exec(
        ["docker", "compose", "-f", compose_path, "up", "-d"],
        timeout=180,
        on_log=on_log,
    )
    if rc != 0:
        raise RuntimeError(f"Failed to start logxal-caddy proxy stack: {out[-1000:]}")

    return {
        "detected_proxy": "caddy_docker",
        "bootstrapped": True,
        "message": "Managed Caddy Docker Proxy + read-only socket proxy is running on logxal-net.",
    }


def normalize_proxy_mode(raw: Optional[str]) -> Optional[str]:
    """Map user/backend proxy identifiers to canonical agent execution modes."""
    val = (raw or "").strip().lower()
    if not val:
        return None
    if val in ("nginx", "nginx_host"):
        return "nginx_host"
    if val in ("caddy", "caddy_host"):
        return "caddy_host"
    if val in ("caddy_docker", "free"):
        return "caddy_docker"
    if val in ("direct", "other_busy", "none"):
        return "direct"
    return None


async def resolve_effective_proxy_mode(
    requested_mode: Optional[str] = None,
    *,
    has_route_host: bool = True,
    is_custom_domain: bool = False,
) -> tuple[str, str]:
    """Determine safe reverse-proxy execution mode from live host :80/:443 ownership.

    Returns ``(effective_proxy_mode, host_owner)``.
    """
    host_owner = await detect_host_port_80_443_owner()
    req = normalize_proxy_mode(requested_mode)

    if not has_route_host:
        return "direct", host_owner

    if host_owner in {"nginx_host", "caddy_host"}:
        return host_owner, host_owner

    if host_owner == "other_busy":
        if is_custom_domain:
            raise RuntimeError(
                "Ports 80/443 are currently occupied by another web server on this VPS. "
                "Free ports 80/443 or use Nginx/Caddy before binding a custom HTTPS domain."
            )
        return "direct", host_owner

    # Ports 80/443 are owned by caddy_docker or free
    if req == "nginx_host" and (os.path.isfile("/run/nginx.pid") or os.path.isdir("/etc/nginx")):
        return "nginx_host", host_owner
    if req == "caddy_host" and (os.path.isfile("/run/caddy.pid") or os.path.isdir("/etc/caddy")):
        return "caddy_host", host_owner
    if req == "direct":
        return "direct", host_owner
    return "caddy_docker", host_owner


def _is_loopback_port_free(port: int) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", port))
            return True
    except OSError:
        return False


async def _allocate_free_loopback_port(exclude: Optional[set[int]] = None) -> int:
    """Allocate an unused 127.0.0.1 host port outside the Linux ephemeral range."""
    async with _get_loopback_alloc_lock():
        used: set[int] = set(exclude or ())
        rc, out = await _run_exec(["docker", "ps", "-a", "--format", "{{.Ports}}"], timeout=10)
        if rc == 0 and out:
            for match in re.findall(r":(\d+)->", out):
                if match.isdigit():
                    used.add(int(match))

        span = _LOOPBACK_PORT_MAX - _LOOPBACK_PORT_MIN + 1
        offset = int(time.monotonic_ns() % span)
        for step in range(span):
            candidate = _LOOPBACK_PORT_MIN + ((offset + step) % span)
            if candidate in used:
                continue
            if _is_loopback_port_free(candidate):
                return candidate
    raise RuntimeError(
        f"No free loopback ports available in {_LOOPBACK_PORT_MIN}-{_LOOPBACK_PORT_MAX} for proxy upstream binding"
    )


async def _inspect_container_loopback_port(container_name: str, container_port: int) -> Optional[int]:
    """Read host port mapped to container_port/tcp via `docker port`."""
    try:
        rc, out = await _run_exec(["docker", "port", container_name, f"{container_port}/tcp"], timeout=10)
    except OSError:
        return None
    if rc != 0 or not out:
        return None
    for line in out.splitlines():
        m = re.search(r":(\d+)\s*$", line.strip())
        if m:
            return int(m.group(1))
    return None


async def _inspect_compose_service_host_port(
    project_name: str,
    service_name: str,
    container_port: int,
    *,
    app_root: Optional[str] = None,
    compose_path: Optional[str] = None,
    override_path: Optional[str] = None,
) -> Optional[int]:
    """Read published host port for a compose service via `docker compose port`."""
    if not _COMPOSE_SVC_RE.match(service_name):
        return None
    base_cmd = ["docker", "compose", "-p", project_name]
    if app_root:
        base_cmd.extend(["--project-directory", app_root])
    if compose_path:
        base_cmd.extend(["-f", compose_path])
    if override_path and os.path.isfile(override_path):
        base_cmd.extend(["-f", override_path])
    exec_kw: dict = {"timeout": 10}
    if app_root:
        exec_kw["cwd"] = app_root
    rc, out = await _run_exec(
        [*base_cmd, "port", "--index", "1", service_name, str(container_port)],
        **exec_kw,
    )
    if rc != 0 or not out:
        rc, out = await _run_exec(
            [*base_cmd, "port", service_name, str(container_port)],
            **exec_kw,
        )
    if rc != 0 or not out:
        return None
    for line in out.splitlines():
        m = re.search(r":(\d+)\s*$", line.strip())
        if m:
            return int(m.group(1))
    return None


def _sudoers_op_path(script_name: str) -> str:
    installed = os.path.join("/opt/logxal/logxal-agent/sudoers-ops", script_name)
    if os.path.isfile(installed):
        return installed
    local = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sudoers-ops", script_name)
    return local if os.path.isfile(local) else installed


async def _run_privileged_op(script_name: str, *args: str, timeout: int = 30) -> tuple[int, str]:
    cmd = ["sudo", "-n", _sudoers_op_path(script_name), *args]
    return await _run_exec(cmd, timeout=timeout)


def _ensure_acme_webroot() -> str:
    """Create world-traversable ACME webroot under `/opt/logxal-proxy/acme`."""
    acme_dir = os.path.join(PROXY_DIR, "acme")
    try:
        os.makedirs(PROXY_DIR, mode=0o751, exist_ok=True)
        os.chmod(PROXY_DIR, 0o751)  # nosec B103  # noqa: S103
    except OSError:
        pass
    try:
        os.makedirs(acme_dir, mode=0o755, exist_ok=True)
        os.chmod(acme_dir, 0o755)  # nosec B103  # noqa: S103
    except OSError:
        pass
    return acme_dir


async def _write_privileged_proxy_file(target_path: str, content: str) -> None:
    """Write root-owned proxy config atomically via staged temp file + op_cp.sh + op_chmod.sh."""
    tmp_path: Optional[str] = None
    try:
        tmp_path = _write_secure_temp_file(content, prefix="logxal_px_")
        os.chmod(tmp_path, 0o600)
        rc_cp, out_cp = await _run_privileged_op("op_cp.sh", "-f", tmp_path, target_path, timeout=20)
        if rc_cp != 0:
            raise RuntimeError(f"Failed writing proxy config {target_path}: {out_cp}")
        await _run_privileged_op("op_chmod.sh", "0644", target_path, timeout=15)
    finally:
        _shred_file(tmp_path)


def _detect_nginx_vhost_paths(app_name: str) -> tuple[str, Optional[str], list[str]]:
    """Return `(primary_conf_path, symlink_path_or_None, legacy_paths)` matching host nginx layout."""
    use_sites_dir = False
    nginx_conf = "/etc/nginx/nginx.conf"
    if os.path.isfile(nginx_conf):
        try:
            with open(nginx_conf, "r", encoding="utf-8", errors="ignore") as fh:
                conf_text = fh.read()
            if "sites-enabled" in conf_text:
                use_sites_dir = True
        except OSError:
            pass
    elif os.path.isdir("/etc/nginx/sites-available") or os.path.isdir("/etc/nginx/sites-enabled"):
        use_sites_dir = True

    if use_sites_dir:
        avail = f"/etc/nginx/sites-available/logxal-{app_name}.conf"
        enabled = f"/etc/nginx/sites-enabled/logxal-{app_name}.conf"
        legacy = [
            f"/etc/nginx/sites-enabled/{app_name}",
            f"/etc/nginx/sites-available/{app_name}",
            f"/etc/nginx/conf.d/logxal-{app_name}.conf",
        ]
        return avail, enabled, legacy

    conf_d = f"/etc/nginx/conf.d/logxal-{app_name}.conf"
    legacy = [
        f"/etc/nginx/sites-enabled/{app_name}",
        f"/etc/nginx/sites-available/{app_name}",
        f"/etc/nginx/sites-enabled/logxal-{app_name}.conf",
        f"/etc/nginx/sites-available/logxal-{app_name}.conf",
    ]
    return conf_d, None, legacy


def _check_nginx_domain_conflict(route_host: str, app_name: str) -> None:
    """Prevent overwriting or shadowing pre-existing non-Logxal Nginx server_name definitions."""
    own_names = {f"logxal-{app_name}.conf", app_name, f"{app_name}.conf"}
    for base_dir in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        if not os.path.isdir(base_dir):
            continue
        try:
            entries = sorted(os.listdir(base_dir))
        except OSError:
            continue
        for fname in entries:
            if fname in own_names:
                continue
            fpath = os.path.join(base_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                    text = fh.read()
            except OSError:
                continue
            for raw_ln in text.splitlines():
                line = raw_ln.split("#", 1)[0].strip()
                if not line.lower().startswith("server_name"):
                    continue
                tokens = [t.rstrip(";").lower() for t in re.split(r"\s+", line)[1:] if t.rstrip(";")]
                if route_host.lower() in tokens:
                    raise RuntimeError(
                        f"Host Nginx configuration '{fpath}' already defines server_name '{route_host}'. "
                        "Use a different domain or remove the conflicting Nginx server block first."
                    )


def _normalize_ingress_routes(routes: Optional[list[dict]], default_port: int) -> list[dict]:
    if not routes:
        return [{"port": int(default_port), "paths": ["/"]}]
    normalized: list[dict] = []
    for item in routes:
        r_port = int(item.get("port") or default_port)
        if not (1 <= r_port <= 65535):
            raise ValueError(f"Invalid route upstream port: {r_port}")
        raw_paths = item.get("paths") or ["/"]
        clean_paths: list[str] = []
        for p in raw_paths:
            sp = str(p).strip()
            if sp.endswith("/*"):
                sp = sp[:-2] or "/"
            elif sp.endswith("*"):
                sp = sp[:-1] or "/"
            if not sp.startswith("/"):
                sp = f"/{sp}"
            if not _ROUTE_PATH_RE.match(sp):
                raise ValueError(f"Invalid ingress route path: {p!r}")
            clean_paths.append(sp)
        normalized.append({"port": r_port, "paths": clean_paths or ["/"]})
    return normalized


def _render_nginx_location_block(loc: str, upstream_port: int) -> str:
    loc_header = "    location / {" if loc == "/" else f"    location ^~ {loc.rstrip('/')} {{"
    return (
        f"{loc_header}\n"
        f"        proxy_pass http://127.0.0.1:{upstream_port};\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        "        proxy_set_header Connection \"upgrade\";\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto $scheme;\n"
        "        proxy_cache_bypass $http_upgrade;\n"
        "        proxy_read_timeout 300;\n"
        "    }\n"
    )


def _render_nginx_server_config(
    *,
    route_host: str,
    routes: list[dict],
    acme_webroot: str,
    ssl_enabled: bool,
) -> str:
    # Put specific prefix routes before catch-all '/'
    expanded: list[tuple[str, int]] = []
    for r in routes:
        for p in r["paths"]:
            expanded.append((p, int(r["port"])))
    expanded.sort(key=lambda item: (item[0] == "/", -len(item[0])))

    proxy_locations = "\n".join(_render_nginx_location_block(p, pt) for p, pt in expanded)
    acme_location = (
        "    location ^~ /.well-known/acme-challenge/ {\n"
        f"        root {acme_webroot};\n"
        "        try_files $uri =404;\n"
        "    }\n"
    )

    if not ssl_enabled:
        return (
            "server {\n"
            "    listen 80;\n"
            "    listen [::]:80;\n"
            f"    server_name {route_host};\n"
            "    client_max_body_size 100M;\n\n"
            f"{acme_location}\n"
            f"{proxy_locations}"
            "}\n"
        )

    return (
        "server {\n"
        "    listen 80;\n"
        "    listen [::]:80;\n"
        f"    server_name {route_host};\n\n"
        f"{acme_location}\n"
        "    location / {\n"
        "        return 301 https://$host$request_uri;\n"
        "    }\n"
        "}\n\n"
        "server {\n"
        "    listen 443 ssl http2;\n"
        "    listen [::]:443 ssl http2;\n"
        f"    server_name {route_host};\n"
        "    client_max_body_size 100M;\n\n"
        f"    ssl_certificate /etc/letsencrypt/live/{route_host}/fullchain.pem;\n"
        f"    ssl_certificate_key /etc/letsencrypt/live/{route_host}/privkey.pem;\n"
        "    ssl_protocols TLSv1.2 TLSv1.3;\n"
        "    ssl_ciphers HIGH:!aNULL:!MD5;\n\n"
        f"{proxy_locations}"
        "}\n"
    )


def _is_generated_domain_host(host: Optional[str]) -> bool:
    if not host:
        return False
    low = host.strip().lower().rstrip(".")
    if low.endswith(_PREVIEW_DOMAIN_SUFFIXES):
        return True
    extra_suffixes = os.environ.get("LOGXAL_GENERATED_DOMAIN_SUFFIXES", "").strip()
    if extra_suffixes:
        for suf in extra_suffixes.split(","):
            s = suf.strip().lower()
            if s:
                if not s.startswith("."):
                    s = f".{s}"
                if low.endswith(s):
                    return True
    return False


def _probe_https_certificate_sync(
    hostname: str,
    port: int = 443,
    timeout_s: float = 3.5,
) -> tuple[bool, Optional[str], Optional[str]]:
    """Verify a publicly trusted TLS certificate is served for hostname on local :443."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout_s) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                issuer_name: Optional[str] = None
                for rdn in cert.get("issuer") or ():
                    for k, v in rdn:
                        if k == "organizationName" and v:
                            issuer_name = str(v)
                            break
                    if issuer_name:
                        break
                if not issuer_name:
                    for rdn in cert.get("issuer") or ():
                        for k, v in rdn:
                            if k == "commonName" and v:
                                issuer_name = str(v)
                                break
                        if issuer_name:
                            break
                return True, issuer_name or "ACME CA", None
    except ConnectionRefusedError as exc:
        return False, None, f"connection_refused: {exc}"
    except (ssl.SSLError, OSError) as exc:
        return False, None, str(exc)


async def _wait_for_https_certificate(
    hostname: str,
    *,
    attempts: int = 3,
    delay_s: float = 1.5,
    timeout_s: float = 3.0,
) -> tuple[bool, Optional[str], Optional[str]]:
    """Poll local :443 briefly for Caddy automatic HTTPS activation without blocking deploys."""
    last_err: Optional[str] = None
    for idx in range(max(1, attempts)):
        ok, issuer, err = await asyncio.to_thread(_probe_https_certificate_sync, hostname, 443, timeout_s)
        if ok:
            return True, issuer, None
        last_err = err
        if err and err.startswith("connection_refused:"):
            break
        if idx + 1 < attempts:
            await asyncio.sleep(delay_s)
    return False, None, last_err


def _build_caddy_docker_labels(
    *,
    route_host: Optional[str],
    generated_route_host: Optional[str],
    port: int,
    tls_email: Optional[str],
) -> list[tuple[str, str]]:
    """Build caddy-docker-proxy labels with HTTP-always-on fallback for generated domains and dual-host support."""
    hosts: list[tuple[str, bool]] = []
    seen: set[str] = set()
    for h in (route_host, generated_route_host):
        if h and h not in seen:
            seen.add(h)
            hosts.append((h, _is_generated_domain_host(h)))
    if not hosts:
        return []

    # Single custom domain: preserve classic single-site caddy label format
    if len(hosts) == 1 and not hosts[0][1]:
        host = hosts[0][0]
        labels = [
            ("caddy", host),
            ("caddy.reverse_proxy", f"{{{{upstreams {port}}}}}"),
        ]
        if tls_email:
            labels.append(("caddy.tls", tls_email))
        return labels

    # Generated domains get explicit http:// + https:// blocks so HTTP works immediately even if ACME fails
    labels: list[tuple[str, str]] = []
    site_idx = 0
    for host, is_gen in hosts:
        if is_gen:
            labels.append((f"caddy_{site_idx}", f"http://{host}"))
            labels.append((f"caddy_{site_idx}.reverse_proxy", f"{{{{upstreams {port}}}}}"))
            site_idx += 1
            labels.append((f"caddy_{site_idx}", f"https://{host}"))
            labels.append((f"caddy_{site_idx}.reverse_proxy", f"{{{{upstreams {port}}}}}"))
            if tls_email:
                labels.append((f"caddy_{site_idx}.tls", tls_email))
            site_idx += 1
        else:
            labels.append((f"caddy_{site_idx}", host))
            labels.append((f"caddy_{site_idx}.reverse_proxy", f"{{{{upstreams {port}}}}}"))
            if tls_email:
                labels.append((f"caddy_{site_idx}.tls", tls_email))
            site_idx += 1
    return labels


def _render_caddy_site_block(
    site_address: str,
    routes: list[dict],
    tls_email: Optional[str],
    *,
    include_tls: bool,
) -> list[str]:
    lines = [f"{site_address} {{"]
    if include_tls and tls_email:
        lines.append(f"    tls {tls_email}")

    specific = [(p, int(r["port"])) for r in routes for p in r["paths"] if p != "/"]
    fallback = next((int(r["port"]) for r in routes if "/" in r["paths"]), int(routes[0]["port"]))

    if not specific:
        lines.append(f"    reverse_proxy 127.0.0.1:{fallback}")
    else:
        for idx, (path_prefix, up_port) in enumerate(specific):
            clean_pref = path_prefix.rstrip("/")
            lines.append(f"    @logxal_route_{idx} path {clean_pref} {clean_pref}/*")
            lines.append(f"    handle @logxal_route_{idx} {{")
            lines.append(f"        reverse_proxy 127.0.0.1:{up_port}")
            lines.append("    }")
        lines.append("    handle {")
        lines.append(f"        reverse_proxy 127.0.0.1:{fallback}")
        lines.append("    }")
    lines.append("}")
    return lines


def _render_caddy_host_config(
    *,
    route_host: Optional[str],
    routes: list[dict],
    tls_email: Optional[str],
    generated_route_host: Optional[str] = None,
) -> str:
    blocks: list[str] = []
    seen: set[str] = set()
    for host in (route_host, generated_route_host):
        if not host or host in seen:
            continue
        seen.add(host)
        if _is_generated_domain_host(host):
            blocks.append("\n".join(_render_caddy_site_block(f"http://{host}", routes, None, include_tls=False)))
            blocks.append("\n".join(_render_caddy_site_block(f"https://{host}", routes, tls_email, include_tls=True)))
        else:
            blocks.append("\n".join(_render_caddy_site_block(host, routes, tls_email, include_tls=True)))
    return "\n\n".join(blocks) + "\n"


async def _restore_or_cleanup_staged_file(
    target_path: str,
    link_path: Optional[str],
    prev_content: Optional[str],
) -> None:
    try:
        if prev_content is not None:
            await _write_privileged_proxy_file(target_path, prev_content)
        else:
            if link_path:
                await _run_privileged_op("op_rm.sh", "-f", link_path, timeout=15)
            await _run_privileged_op("op_rm.sh", "-f", target_path, timeout=15)
    except Exception:
        pass


async def _certbot_cert_present(route_host: str) -> bool:
    clean_host = validate_route_host(route_host)
    if not clean_host:
        return False
    cert_path = f"/etc/letsencrypt/live/{clean_host}/fullchain.pem"
    if os.path.isfile(cert_path):
        return True
    rc, _ = await _run_privileged_op("op_ssltls.sh", "cert-exists", clean_host, timeout=10)
    return rc == 0


async def _attempt_certbot_webroot(
    route_host: str,
    *,
    acme_root: str,
    tls_email: Optional[str],
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> tuple[bool, str]:
    """Attempt non-blocking Certbot ACME webroot issuance for route_host."""
    if await _certbot_cert_present(route_host):
        return True, ""
    if not tls_email:
        return False, "TLS email not supplied; skipping automated Certbot issuance."
    if on_log:
        await on_log(f"[proxy:nginx_host] Provisioning Let's Encrypt certificate via ACME webroot for {route_host}...\n")
    has_certbot = any(
        os.path.isfile(p) for p in ("/usr/bin/certbot", "/snap/bin/certbot", "/usr/local/bin/certbot")
    )
    if not has_certbot:
        rc_ic, out_ic = await _run_privileged_op("op_install_certbot.sh", timeout=240)
        if rc_ic != 0:
            return False, f"certbot unavailable: {out_ic.strip()}"
    rc_cb, out_cb = await _run_privileged_op(
        "op_ssltls.sh",
        "certonly",
        "--webroot",
        "-w",
        acme_root,
        "-d",
        route_host,
        "--non-interactive",
        "--agree-tos",
        "--keep-until-expiring",
        "-m",
        tls_email,
        timeout=180,
    )
    if rc_cb == 0:
        if await _certbot_cert_present(route_host):
            return True, ""
        return False, "Certbot exited 0 but certificate file was not found."
    return False, out_cb.strip()[-500:]


async def _provision_nginx_site(
    *,
    app_name: str,
    route_host: Optional[str],
    routes: list[dict],
    tls_email: Optional[str],
    generated_route_host: Optional[str] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    """Configure non-destructive host Nginx server block(s) + non-blocking webroot ACME TLS."""
    active_hosts: list[str] = []
    for h in (route_host, generated_route_host):
        if h and h not in active_hosts:
            active_hosts.append(h)
    if not active_hosts:
        return {"proxy_mode": "nginx_host", "ssl_active": False, "effective_url": None, "ssl_warning": None}

    for h in active_hosts:
        _check_nginx_domain_conflict(h, app_name)
    acme_root = _ensure_acme_webroot()
    avail_path, link_path, legacy_paths = _detect_nginx_vhost_paths(app_name)

    def _read_optional_file(path: str) -> Optional[str]:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    return fh.read()
            except OSError:
                return None
        return None

    prev_content = await asyncio.to_thread(_read_optional_file, avail_path)

    http_conf = "\n".join(
        _render_nginx_server_config(route_host=h, routes=routes, acme_webroot=acme_root, ssl_enabled=False)
        for h in active_hosts
    )
    await _write_privileged_proxy_file(avail_path, http_conf)
    if link_path:
        rc_ln, out_ln = await _run_privileged_op("op_ln.sh", "-sf", avail_path, link_path, timeout=15)
        if rc_ln != 0:
            await _restore_or_cleanup_staged_file(avail_path, link_path, prev_content)
            raise RuntimeError(f"Failed linking Nginx site {link_path}: {out_ln}")

    rc_t, out_t = await _run_privileged_op("op_nginx_test.sh", timeout=20)
    if rc_t != 0:
        await _restore_or_cleanup_staged_file(avail_path, link_path, prev_content)
        await _run_privileged_op("op_nginx_reload.sh", timeout=20)
        raise RuntimeError(f"Host Nginx configuration test failed (rolled back): {out_t}")

    rc_rel, out_rel = await _run_privileged_op("op_nginx_reload.sh", timeout=20)
    if rc_rel != 0:
        await _restore_or_cleanup_staged_file(avail_path, link_path, prev_content)
        raise RuntimeError(f"Host Nginx reload failed (rolled back): {out_rel}")

    for lp in legacy_paths:
        if lp != avail_path and lp != link_path:
            await _run_privileged_op("op_rm.sh", "-f", lp, timeout=10)

    if on_log:
        await on_log(f"[proxy:nginx_host] HTTP server block active for {', '.join(active_hosts)}.\n")

    ssl_state: dict[str, tuple[bool, str]] = {}
    for h in active_hosts:
        if _is_generated_domain_host(h):
            cert_exists = await _certbot_cert_present(h)
            ssl_state[h] = (cert_exists, "")
            if not cert_exists and on_log:
                await on_log(
                    f"[proxy:nginx_host] Generated preview domain {h} served over HTTP without automated Certbot issuance.\n"
                )
        else:
            ready, err = await _attempt_certbot_webroot(h, acme_root=acme_root, tls_email=tls_email, on_log=on_log)
            ssl_state[h] = (ready, err)

    if any(ready for ready, _ in ssl_state.values()):
        combined_conf = "\n".join(
            _render_nginx_server_config(
                route_host=h,
                routes=routes,
                acme_webroot=acme_root,
                ssl_enabled=ssl_state[h][0],
            )
            for h in active_hosts
        )
        await _write_privileged_proxy_file(avail_path, combined_conf)
        rc_t2, out_t2 = await _run_privileged_op("op_nginx_test.sh", timeout=20)
        if rc_t2 == 0:
            rc_rel2, out_rel2 = await _run_privileged_op("op_nginx_reload.sh", timeout=20)
            if rc_rel2 != 0:
                await _write_privileged_proxy_file(avail_path, http_conf)
                await _run_privileged_op("op_nginx_reload.sh", timeout=20)
                for h in active_hosts:
                    ssl_state[h] = (False, out_rel2.strip()[-400:])
        else:
            await _write_privileged_proxy_file(avail_path, http_conf)
            await _run_privileged_op("op_nginx_reload.sh", timeout=20)
            for h in active_hosts:
                ssl_state[h] = (False, out_t2.strip()[-400:])

    primary_host = route_host or active_hosts[0]
    primary_ready, primary_err = ssl_state[primary_host]
    is_preview = _is_generated_domain_host(primary_host)

    result: dict = {
        "proxy_mode": "nginx_host",
        "ssl_active": primary_ready,
        "ssl_issuer": "Let's Encrypt" if primary_ready else None,
        "effective_url": f"https://{primary_host}" if primary_ready else f"http://{primary_host}",
        "ssl_warning": None
        if primary_ready
        else (
            f"Host Nginx HTTP active at http://{primary_host}; HTTPS deferred ({primary_err})."
            if primary_err
            else f"Host Nginx HTTP active at http://{primary_host}."
        ),
        "is_preview": is_preview,
    }
    if generated_route_host and generated_route_host in ssl_state:
        gen_ready, gen_err = ssl_state[generated_route_host]
        result["generated_ssl_active"] = gen_ready
        result["generated_ssl_issuer"] = "Let's Encrypt" if gen_ready else None
        result["generated_ssl_warning"] = None if gen_ready else (gen_err or "HTTPS deferred")

    if on_log:
        if primary_ready:
            await on_log(f"[proxy:nginx_host] HTTPS active for https://{primary_host}.\n")
        elif result["ssl_warning"]:
            await on_log(f"[proxy:nginx_host] {result['ssl_warning']}\n")
    return result


async def _provision_caddy_host_site(
    *,
    app_name: str,
    route_host: Optional[str],
    routes: list[dict],
    tls_email: Optional[str],
    generated_route_host: Optional[str] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    """Configure non-destructive host Caddy `/etc/caddy/sites/logxal-<app>.caddy` route."""
    primary_host = route_host or generated_route_host
    if not primary_host:
        return {"proxy_mode": "caddy_host", "ssl_active": False, "effective_url": None, "ssl_warning": None}

    site_path = f"/etc/caddy/sites/logxal-{app_name}.caddy"
    legacy_path = f"/etc/caddy/sites/{app_name}.caddy"
    def _read_optional_caddy(path: str) -> Optional[str]:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                    return fh.read()
            except OSError:
                return None
        return None

    prev_content = await asyncio.to_thread(_read_optional_caddy, site_path)

    caddy_conf = _render_caddy_host_config(
        route_host=route_host,
        routes=routes,
        tls_email=tls_email,
        generated_route_host=generated_route_host,
    )
    await _write_privileged_proxy_file(site_path, caddy_conf)

    rc_test, out_test = await _run_privileged_op("op_caddy_test.sh", timeout=20)
    if rc_test != 0:
        await _restore_or_cleanup_staged_file(site_path, None, prev_content)
        raise RuntimeError(f"Host Caddy validation failed (rolled back): {out_test}")

    rc_rel, out_rel = await _run_privileged_op("op_caddy_reload.sh", timeout=30)
    if rc_rel != 0:
        await _restore_or_cleanup_staged_file(site_path, None, prev_content)
        await _run_privileged_op("op_caddy_reload.sh", timeout=20)
        raise RuntimeError(f"Host Caddy reload failed (rolled back): {out_rel}")

    if legacy_path != site_path:
        await _run_privileged_op("op_rm.sh", "-f", legacy_path, timeout=10)

    ok_primary, issuer_primary, err_primary = await _wait_for_https_certificate(primary_host, attempts=2, delay_s=1.5)
    result: dict = {
        "proxy_mode": "caddy_host",
        "ssl_active": ok_primary,
        "ssl_issuer": issuer_primary,
        "effective_url": f"https://{primary_host}" if ok_primary else f"http://{primary_host}",
        "ssl_warning": None if ok_primary else f"HTTP active at http://{primary_host}; HTTPS provisioning ({err_primary or 'pending'}).",
    }
    if generated_route_host and generated_route_host != primary_host:
        ok_gen, issuer_gen, err_gen = await _wait_for_https_certificate(generated_route_host, attempts=2, delay_s=1.0)
        result["generated_ssl_active"] = ok_gen
        result["generated_ssl_issuer"] = issuer_gen
        result["generated_ssl_warning"] = None if ok_gen else (err_gen or "HTTPS provisioning pending")
    elif generated_route_host == primary_host:
        result["generated_ssl_active"] = ok_primary
        result["generated_ssl_issuer"] = issuer_primary
        result["generated_ssl_warning"] = None if ok_primary else (err_primary or "HTTPS provisioning pending")

    if on_log:
        await on_log(f"[proxy:caddy_host] Host Caddy route active at {result['effective_url']}.\n")
    return result


async def _provision_host_proxy_site(
    *,
    proxy_mode: str,
    app_name: str,
    route_host: Optional[str],
    routes: list[dict],
    tls_email: Optional[str],
    generated_route_host: Optional[str] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    if not route_host and not generated_route_host:
        return {"proxy_mode": proxy_mode, "ssl_active": False, "effective_url": None, "ssl_warning": None}
    if proxy_mode == "nginx_host":
        return await _provision_nginx_site(
            app_name=app_name,
            route_host=route_host,
            routes=routes,
            tls_email=tls_email,
            generated_route_host=generated_route_host,
            on_log=on_log,
        )
    if proxy_mode == "caddy_host":
        return await _provision_caddy_host_site(
            app_name=app_name,
            route_host=route_host,
            routes=routes,
            tls_email=tls_email,
            generated_route_host=generated_route_host,
            on_log=on_log,
        )
    target = route_host or generated_route_host
    if proxy_mode == "caddy_docker" and target:
        ok, issuer, err = await _wait_for_https_certificate(target, attempts=2, delay_s=1.0)
        return {
            "proxy_mode": proxy_mode,
            "ssl_active": ok,
            "ssl_issuer": issuer,
            "effective_url": f"https://{target}" if ok else f"http://{target}",
            "ssl_warning": None if ok else (err or "HTTPS provisioning pending"),
        }
    return {
        "proxy_mode": proxy_mode,
        "ssl_active": False,
        "effective_url": None,
        "ssl_warning": None,
    }


async def _cleanup_host_proxy_routes(
    *,
    app_name: str,
    domain: Optional[str] = None,
) -> None:
    """Best-effort removal of Logxal-managed host Nginx / Caddy route files and Certbot cert."""
    nginx_paths = [
        f"/etc/nginx/sites-enabled/logxal-{app_name}.conf",
        f"/etc/nginx/sites-available/logxal-{app_name}.conf",
        f"/etc/nginx/conf.d/logxal-{app_name}.conf",
        f"/etc/nginx/sites-enabled/{app_name}",
        f"/etc/nginx/sites-available/{app_name}",
        f"/etc/nginx/conf.d/{app_name}.conf",
    ]
    nginx_removed = False
    for p in nginx_paths:
        rc_ls, _ = await _run_privileged_op("op_ls.sh", p, timeout=10)
        if rc_ls == 0:
            rc, _ = await _run_privileged_op("op_rm.sh", "-f", p, timeout=10)
            if rc == 0:
                nginx_removed = True
    if nginx_removed and (os.path.isdir("/etc/nginx") or os.path.isfile("/run/nginx.pid")):
        rc_nt, _ = await _run_privileged_op("op_nginx_test.sh", timeout=15)
        if rc_nt == 0:
            await _run_privileged_op("op_nginx_reload.sh", timeout=20)

    caddy_removed = False
    for p in (f"/etc/caddy/sites/logxal-{app_name}.caddy", f"/etc/caddy/sites/{app_name}.caddy"):
        rc_ls, _ = await _run_privileged_op("op_ls.sh", p, timeout=10)
        if rc_ls == 0:
            rc, _ = await _run_privileged_op("op_rm.sh", "-f", p, timeout=10)
            if rc == 0:
                caddy_removed = True
    if caddy_removed and (os.path.isdir("/etc/caddy") or os.path.isfile("/run/caddy.pid")):
        await _run_privileged_op("op_caddy_reload.sh", timeout=20)

    if domain:
        clean_dom = validate_route_host(domain)
        if clean_dom and await _certbot_cert_present(clean_dom):
            await _run_privileged_op(
                "op_ssltls.sh",
                "delete",
                "--cert-name",
                clean_dom,
                "--non-interactive",
                timeout=60,
            )


async def _probe_container_health(
    container_name: str,
    port: int,
    healthcheck_path: str = "/",
    timeout_s: int = 30,
    host_port: Optional[int] = None,
) -> tuple[bool, str]:
    """Probe candidate container over loopback port or Docker network IP before cutting over traffic."""
    path = healthcheck_path if healthcheck_path.startswith("/") else f"/{healthcheck_path}"
    deadline = time.monotonic() + max(5, int(timeout_s))
    last_err = "container did not answer before timeout"

    while time.monotonic() < deadline:
        target_ip = "127.0.0.1" if host_port else ""
        target_port = int(host_port) if host_port else int(port)

        if not target_ip:
            rc, ip_out = await _run_exec(
                [
                    "docker",
                    "inspect",
                    "-f",
                    "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                    container_name,
                ],
                timeout=10,
            )
            tokens = [tok.strip() for tok in (ip_out or "").split() if tok.strip()]
            target_ip = tokens[0] if (rc == 0 and tokens) else ""

        if not target_ip:
            rc_st, st_out = await _run_exec(
                ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
                timeout=10,
            )
            if rc_st == 0 and st_out.strip().lower() == "false":
                _, logs = await _run_exec(["docker", "logs", "--tail", "80", container_name], timeout=10)
                return False, f"Candidate container crashed on startup:\n{logs}"
            await asyncio.sleep(1.0)
            continue

        # Check early exit even when host_port is bound
        if host_port:
            rc_st, st_out = await _run_exec(
                ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
                timeout=10,
            )
            if rc_st == 0 and st_out.strip().lower() == "false":
                _, logs = await _run_exec(["docker", "logs", "--tail", "80", container_name], timeout=10)
                return False, f"Candidate container crashed on startup:\n{logs}"

        url = f"http://{target_ip}:{target_port}{path}"
        if not url.startswith("http://"):
            raise ValueError(f"Unsupported probe URL scheme: {url}")
        try:
            def _http_probe(target_url: str = url) -> int:
                req = Request(target_url, method="GET")  # nosec B310  # noqa: S310
                with urlopen(req, timeout=3.0) as resp:  # nosec B310  # noqa: S310
                    return int(resp.status)

            status_code = await asyncio.to_thread(_http_probe)
            if 100 <= status_code < 500:
                return True, f"HTTP {status_code} from {url}"
            last_err = f"HTTP {status_code} from {url}"
        except Exception as exc:
            last_err = str(exc)
            err_code = getattr(exc, "code", None)
            if isinstance(err_code, int) and 100 <= err_code < 500:
                return True, f"HTTP {err_code} from {url}"

        await asyncio.sleep(1.5)

    _, logs = await _run_exec(["docker", "logs", "--tail", "80", container_name], timeout=10)
    return False, f"Healthcheck failed ({last_err}). Recent candidate logs:\n{logs}"


async def _prune_old_app_images(app_name: str, keep_count: int = RETAIN_IMAGE_COUNT) -> None:
    """Retain the last N successful tagged images for <10s local rollback and prune older ones."""
    rc, out = await _run_exec(
        [
            "docker",
            "image",
            "ls",
            f"logxal/{app_name}",
            "--format",
            "{{.Repository}}:{{.Tag}}|{{.CreatedAt}}",
        ],
        timeout=20,
    )
    if rc != 0 or not out.strip():
        return
    tags = [ln.split("|", 1)[0].strip() for ln in out.splitlines() if "|" in ln]
    for stale_tag in tags[keep_count:]:
        if _IMAGE_TAG_RE.match(stale_tag):
            await _run_exec(["docker", "rmi", "-f", stale_tag], timeout=30)


async def _blue_green_cutover(
    *,
    app_name: str,
    image_tag: str,
    port: int,
    active_slot: str,
    route_host: Optional[str],
    tls_email: Optional[str],
    env_file_content: Optional[str],
    memory_limit: str,
    cpu_limit: float,
    healthcheck_path: str,
    healthcheck_timeout_s: int,
    proxy_mode: Optional[str] = None,
    is_custom_domain: bool = False,
    generated_route_host: Optional[str] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    """Start candidate container on next slot, healthcheck, cut over proxy traffic, then stop old slot.

    Supports ``caddy_docker`` (Docker labels), ``nginx_host`` / ``caddy_host`` (loopback
    host port + atomic proxy config reload), and ``direct`` (direct port bind).
    If the candidate fails, ONLY the candidate is removed — the old slot stays live.
    """
    has_any_host = bool(route_host or generated_route_host)
    is_custom = is_custom_domain or bool(route_host and not _is_generated_domain_host(route_host))
    eff_mode, host_owner = await resolve_effective_proxy_mode(
        proxy_mode,
        has_route_host=has_any_host,
        is_custom_domain=is_custom,
    )

    current_slot = "green" if active_slot == "green" else "blue"
    next_slot = "green" if current_slot == "blue" else "blue"
    cand_name = f"logxal-{app_name}-{next_slot}"
    old_name = f"logxal-{app_name}-{current_slot}"

    # Attach to shared logxal-net only in caddy_docker mode; isolate host-proxy/direct containers per-app
    container_network = INGRESS_NETWORK if eff_mode == "caddy_docker" else f"logxal-app-{app_name}"
    await _run_exec(["docker", "network", "create", container_network], timeout=15)

    # Remove any leftover dead candidate container from a previous failed attempt (NEVER touches old_name!)
    await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)

    env_tmp_path: Optional[str] = None
    try:
        if env_file_content:
            env_tmp_path = _write_secure_temp_file(env_file_content, prefix=f"logxal_run_{app_name}_")

        def _build_run_args(
            *,
            with_traffic_labels: bool = False,
            bind_spec: Optional[str] = None,
        ) -> list[str]:
            cmd = [
                "docker",
                "run",
                "-d",
                "--name",
                cand_name,
                "--restart",
                "unless-stopped",
                "--network",
                container_network,
                "--memory",
                memory_limit,
                "--cpus",
                str(cpu_limit),
                "--pids-limit",
                "512",
                "--label",
                f"logxal.app={app_name}",
                "--label",
                f"logxal.slot={next_slot}",
                "--label",
                "logxal.retain=true",
            ]
            if bind_spec:
                cmd.extend(["-p", bind_spec])
            if env_tmp_path:
                cmd.extend(["--env-file", env_tmp_path])
            if with_traffic_labels and has_any_host:
                for lbl_k, lbl_v in _build_caddy_docker_labels(
                    route_host=route_host,
                    generated_route_host=generated_route_host,
                    port=port,
                    tls_email=tls_email,
                ):
                    cmd.extend(["--label", f"{lbl_k}={lbl_v}"])
            cmd.append(image_tag)
            return cmd

        loopback_port: Optional[int] = None
        if eff_mode in {"nginx_host", "caddy_host"}:
            loopback_port = await _allocate_free_loopback_port()
            initial_bind = f"127.0.0.1:{loopback_port}:{port}"
        else:
            initial_bind = None

        if on_log:
            await on_log(
                f"[blue-green] Starting candidate slot '{next_slot}' ({cand_name}, proxy={eff_mode})...\n"
            )

        rc, out = await _run_exec(
            _build_run_args(with_traffic_labels=False, bind_spec=initial_bind),
            timeout=60,
            on_log=on_log,
        )
        if rc != 0:
            raise RuntimeError(f"Candidate container failed to start: {out[-1000:]}")

        if on_log:
            await on_log(
                f"[blue-green] Healthchecking candidate on :{port}{healthcheck_path} (timeout {healthcheck_timeout_s}s)...\n"
            )
        healthy, probe_msg = await _probe_container_health(
            cand_name,
            port=port,
            healthcheck_path=healthcheck_path,
            timeout_s=healthcheck_timeout_s,
            host_port=loopback_port,
        )
        if not healthy:
            await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)
            raise RuntimeError(
                f"Candidate slot '{next_slot}' failed healthcheck — previous slot '{current_slot}' kept live. {probe_msg}"
            )

        if on_log:
            await on_log(f"[blue-green] Candidate healthy ({probe_msg}). Switching traffic...\n")

        proxy_meta: dict = {
            "proxy_mode": eff_mode,
            "detected_proxy": host_owner,
            "ssl_active": False,
            "effective_url": None,
            "ssl_warning": None,
        }

        if eff_mode in {"nginx_host", "caddy_host"} and has_any_host:
            if loopback_port is None:
                raise RuntimeError("Loopback port missing for host proxy promotion")
            try:
                proxy_res = await _provision_host_proxy_site(
                    proxy_mode=eff_mode,
                    app_name=app_name,
                    route_host=route_host,
                    generated_route_host=generated_route_host,
                    routes=[{"port": loopback_port, "paths": ["/"]}],
                    tls_email=tls_email,
                    on_log=on_log,
                )
                proxy_meta.update(proxy_res)
                proxy_meta["upstream_port"] = loopback_port
            except Exception as proxy_exc:
                await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)
                raise RuntimeError(
                    f"Host proxy update failed — previous slot '{current_slot}' kept live. {proxy_exc}"
                ) from proxy_exc
        elif eff_mode == "caddy_docker" and has_any_host:
            # Promote candidate with immutable Docker labels for Caddy Docker Proxy
            await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)
            rc_prom, out_prom = await _run_exec(
                _build_run_args(with_traffic_labels=True),
                timeout=60,
                on_log=on_log,
            )
            if rc_prom != 0:
                raise RuntimeError(f"Failed to promote candidate container: {out_prom[-1000:]}")
            ok_prom, prom_msg = await _probe_container_health(
                cand_name,
                port=port,
                healthcheck_path=healthcheck_path,
                timeout_s=min(healthcheck_timeout_s, 20),
            )
            if not ok_prom:
                await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)
                raise RuntimeError(
                    f"Promoted candidate failed verification — previous slot '{current_slot}' kept live. {prom_msg}"
                )
            # Remove old slot immediately before short settle window so Caddy stops routing to old slot
            await _run_exec(["docker", "stop", "-t", "10", old_name], timeout=20)
            await _run_exec(["docker", "rm", "-f", old_name], timeout=15)
            await asyncio.sleep(1.0)

            primary_host = route_host or generated_route_host
            if primary_host is None:
                raise RuntimeError("Primary route host missing for caddy_docker promotion")
            ok_tls, issuer_tls, err_tls = await _wait_for_https_certificate(primary_host, attempts=2, delay_s=1.5)
            proxy_meta["ssl_active"] = ok_tls
            proxy_meta["ssl_issuer"] = issuer_tls
            proxy_meta["effective_url"] = f"https://{primary_host}" if ok_tls else f"http://{primary_host}"
            proxy_meta["ssl_warning"] = None if ok_tls else (err_tls or "HTTPS certificate provisioning pending")
            if generated_route_host and generated_route_host != primary_host:
                ok_gen, issuer_gen, err_gen = await _wait_for_https_certificate(generated_route_host, attempts=2, delay_s=1.0)
                proxy_meta["generated_ssl_active"] = ok_gen
                proxy_meta["generated_ssl_issuer"] = issuer_gen
                proxy_meta["generated_ssl_warning"] = None if ok_gen else (err_gen or "HTTPS certificate provisioning pending")
            elif generated_route_host == primary_host:
                proxy_meta["generated_ssl_active"] = ok_tls
                proxy_meta["generated_ssl_issuer"] = issuer_tls
                proxy_meta["generated_ssl_warning"] = proxy_meta["ssl_warning"]
        elif eff_mode == "direct":
            # Stop old slot holding direct port (WITHOUT removing it yet) only AFTER candidate passed healthcheck
            await _run_exec(["docker", "stop", "-t", "10", old_name], timeout=20)
            await _run_exec(["docker", "rm", "-f", cand_name], timeout=20)
            rc_dir, out_dir = await _run_exec(
                _build_run_args(with_traffic_labels=False, bind_spec=f"{port}:{port}"),
                timeout=60,
                on_log=on_log,
            )
            if rc_dir != 0:
                await _run_exec(["docker", "rm", "-f", cand_name], timeout=15)
                await _run_exec(["docker", "start", old_name], timeout=20)
                raise RuntimeError(f"Failed binding candidate to port {port} (previous slot restored): {out_dir[-1000:]}")
            ok_dir, dir_msg = await _probe_container_health(
                cand_name,
                port=port,
                healthcheck_path=healthcheck_path,
                timeout_s=min(healthcheck_timeout_s, 20),
                host_port=port,
            )
            if not ok_dir:
                await _run_exec(["docker", "rm", "-f", cand_name], timeout=15)
                await _run_exec(["docker", "start", old_name], timeout=20)
                raise RuntimeError(f"Candidate failed healthcheck on port {port} (previous slot restored): {dir_msg}")
            await _run_exec(["docker", "rm", "-f", old_name], timeout=15)
            proxy_meta["upstream_port"] = port

        # Gracefully drain & remove old slot container (no-op if already removed in direct mode)
        await _run_exec(["docker", "stop", "-t", "10", old_name], timeout=20)
        await _run_exec(["docker", "rm", "-f", old_name], timeout=15)

        await _prune_old_app_images(app_name, keep_count=RETAIN_IMAGE_COUNT)

        return {
            "active_slot": next_slot,
            "container_name": cand_name,
            "image_tag": image_tag,
            "route_host": route_host,
            **proxy_meta,
        }
    finally:
        _shred_file(env_tmp_path)


async def _build_image(
    *,
    app_name: str,
    app_root: str,
    image_tag: str,
    stack_type: str,
    memory_limit: str,
    cpu_limit: float,
    node_options: Optional[str],
    env_file_content: Optional[str],
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
    cancel_event: Optional[asyncio.Event] = None,
) -> str:
    """Build OCI image via Railpack + BuildKit or native Dockerfile using --secret mounts."""
    mode = detect_build_mode(app_root, stack_type=stack_type)
    secret_path: Optional[str] = None
    plan_dir: Optional[str] = None
    build_staging_base: Optional[str] = None
    cancel_kw: dict[str, Any] = {"cancel_event": cancel_event} if cancel_event is not None else {}

    try:
        if env_file_content:
            secret_path = _write_secure_temp_file(env_file_content, prefix=f"logxal_bld_{app_name}_")

        cpu_jobs = str(max(1, int(round(cpu_limit or 1.0))))
        build_env = {
            "DOCKER_BUILDKIT": "1",
            "GOMAXPROCS": cpu_jobs,
            "CARGO_BUILD_JOBS": cpu_jobs,
            "MAKEFLAGS": f"-j{cpu_jobs}",
        }
        compiler_cap_build_args = [
            ("--build-arg", f"GOMAXPROCS={cpu_jobs}"),
            ("--build-arg", f"CARGO_BUILD_JOBS={cpu_jobs}"),
            ("--build-arg", f"MAKEFLAGS=-j{cpu_jobs}"),
        ]
        public_build_args = _extract_public_build_env_args(env_file_content)
        if mode == "dockerfile":
            if on_log:
                await on_log(f"[build] Native Dockerfile detected. Running BuildKit ({memory_limit}, {cpu_limit} CPU)...\n")
            args = [
                "docker",
                "buildx",
                "build",
                "--load",
                "--label",
                "logxal.retain=true",
                "--label",
                f"logxal.app={app_name}",
                "-t",
                image_tag,
            ]
            for flag_k, flag_v in compiler_cap_build_args:
                args.extend([flag_k, flag_v])
            if node_options:
                args.extend(["--build-arg", f"NODE_OPTIONS={node_options}"])
            for pk, pv in public_build_args:
                args.extend(["--build-arg", f"{pk}={pv}"])
            if secret_path:
                args.extend(["--secret", f"id=env_file,src={secret_path}"])
            args.append(app_root)

            rc, out = await _run_exec(args, timeout=1200, extra_env=build_env, on_log=on_log, **cancel_kw)
            if rc != 0:
                raise RuntimeError(f"Docker BuildKit build failed:\n{out[-4000:]}")
            return mode

        if mode == "railpack":
            if on_log:
                await on_log(f"[build] Zero-config repo detected. Preparing Railpack build plan ({memory_limit}, {cpu_limit} CPU)...\n")
            # AG-04: Stage Railpack plan artifacts under app_root/.logxal-build so op_docker_deploy.sh
            # managed-root allowlist accepts both -v plan_dir:/out and buildx -f plan_file.
            build_staging_base = os.path.join(app_root, ".logxal-build")
            os.makedirs(build_staging_base, mode=0o700, exist_ok=True)
            plan_dir = tempfile.mkdtemp(prefix=f"rp_{app_name}_", dir=build_staging_base)
            railpack_bin = shutil.which("railpack") or (
                "/usr/local/bin/railpack" if os.path.isfile("/usr/local/bin/railpack") else None
            )
            if railpack_bin:
                rp_args = [
                    railpack_bin,
                    "prepare",
                    app_root,
                    "--plan-out",
                    os.path.join(plan_dir, "railpack-plan.json"),
                    "--info-out",
                    os.path.join(plan_dir, "railpack-info.json"),
                ]
            elif RAILPACK_IMAGE:
                rp_args = [
                    "docker",
                    "run",
                    "--rm",
                    "--memory",
                    memory_limit,
                    "--cpus",
                    str(cpu_limit),
                    "--pids-limit",
                    "512",
                    "-v",
                    f"{app_root}:/src:ro",
                    "-v",
                    f"{plan_dir}:/out",
                    RAILPACK_IMAGE,
                    "prepare",
                    "/src",
                    "--plan-out",
                    "/out/railpack-plan.json",
                    "--info-out",
                    "/out/railpack-info.json",
                ]
            else:
                raise RuntimeError(
                    "Railpack CLI binary is not installed on this VPS (/usr/local/bin/railpack). "
                    "Upgrade the agent (`update.sh`) or select an explicit stack type (e.g., dockerfile, nextjs, fastapi)."
                )
            rc_rp, out_rp = await _run_exec(rp_args, timeout=300, on_log=on_log, **cancel_kw)
            if rc_rp != 0:
                raise RuntimeError(f"Railpack prepare failed:\n{out_rp[-3000:]}")

            plan_file = os.path.join(plan_dir, "railpack-plan.json")
            bx_args = [
                "docker",
                "buildx",
                "build",
                "--load",
                "--build-arg",
                f"BUILDKIT_SYNTAX={RAILPACK_FRONTEND_SYNTAX}",
                "--label",
                "logxal.retain=true",
                "--label",
                f"logxal.app={app_name}",
                "-f",
                plan_file,
                "-t",
                image_tag,
            ]
            for flag_k, flag_v in compiler_cap_build_args:
                bx_args.extend([flag_k, flag_v])
            if node_options:
                bx_args.extend(["--build-arg", f"NODE_OPTIONS={node_options}"])
            for pk, pv in public_build_args:
                bx_args.extend(["--build-arg", f"{pk}={pv}"])
            if secret_path:
                bx_args.extend(["--secret", f"id=env_file,src={secret_path}"])
            bx_args.append(app_root)

            rc_bx, out_bx = await _run_exec(bx_args, timeout=1200, extra_env=build_env, on_log=on_log, **cancel_kw)
            if rc_bx != 0:
                raise RuntimeError(f"Railpack BuildKit build failed:\n{out_bx[-4000:]}")
            return mode

        # Native docker-compose pass-through (validated strictly before build; disallow Caddy hijacking)
        compose_path = _find_compose_file(app_root)
        if not compose_path:
            raise ValueError(f"No compose file found in {app_root}")
        await _validate_compose_file_security(compose_path, app_root, allow_caddy_labels=False)
        if on_log:
            await on_log("[build] Native docker-compose.yml validated. Building via docker compose...\n")
        compose_build_cmd = ["docker", "compose", "-p", app_name, "-f", compose_path, "build"]
        for flag_k, flag_v in compiler_cap_build_args:
            compose_build_cmd.extend([flag_k, flag_v])
        rc_c, out_c = await _run_exec(
            compose_build_cmd,
            cwd=app_root,
            timeout=1200,
            extra_env=build_env,
            on_log=on_log,
            **cancel_kw,
        )
        if rc_c != 0:
            raise RuntimeError(f"docker compose build failed:\n{out_c[-4000:]}")
        return mode
    finally:
        _shred_file(secret_path)
        if plan_dir and os.path.isdir(plan_dir):
            shutil.rmtree(plan_dir, ignore_errors=True)
        if build_staging_base and os.path.isdir(build_staging_base):
            try:
                os.rmdir(build_staging_base)
            except OSError:
                pass


async def _inspect_compose_services_meta(app_root: str, compose_path: str) -> dict:
    """Return resolved `docker compose config --format json` services dict, or empty dict."""
    rc_cfg, cfg_out = await _run_exec(
        ["docker", "compose", "-f", compose_path, "config", "--format", "json"],
        cwd=app_root,
        timeout=20,
    )
    if rc_cfg == 0 and cfg_out:
        brace_idx = cfg_out.find("{")
        if brace_idx >= 0:
            try:
                parsed = json.loads(cfg_out[brace_idx:])
                if isinstance(parsed, dict) and isinstance(parsed.get("services"), dict):
                    return parsed["services"]
            except json.JSONDecodeError:
                pass
    return {}


def _infer_compose_ingress_targets(
    *,
    services_meta: dict,
    requested_routes: Optional[list[dict]],
    default_port: int,
    compose_service: Optional[str] = None,
) -> list[dict]:
    """Identify Compose ingress `(service, port, paths)` entries cleanly without PyYAML."""
    if requested_routes:
        out: list[dict] = []
        for r in requested_routes:
            svc = str(r.get("service") or compose_service or "").strip()
            if not svc or not _COMPOSE_SVC_RE.match(svc):
                raise ValueError(f"Invalid compose ingress service: {svc!r}")
            r_port = int(r.get("port") or default_port)
            if not (1 <= r_port <= 65535):
                raise ValueError(f"Invalid ingress port: {r_port}")
            paths = list(r.get("paths") or ["/"])
            out.append({"service": svc, "port": r_port, "paths": paths})
        return out

    if compose_service and _COMPOSE_SVC_RE.match(compose_service):
        return [{"service": compose_service, "port": int(default_port), "paths": ["/"]}]

    if services_meta:
        # Prefer service with caddy labels or matching target port/expose
        for svc_name, svc_def in services_meta.items():
            if not isinstance(svc_def, dict):
                continue
            labels = svc_def.get("labels") or {}
            if isinstance(labels, dict) and any(str(k).startswith("caddy") for k in labels):
                return [{"service": str(svc_name), "port": int(default_port), "paths": ["/"]}]
        for svc_name, svc_def in services_meta.items():
            if not isinstance(svc_def, dict):
                continue
            for p_entry in svc_def.get("ports") or []:
                if isinstance(p_entry, dict) and int(p_entry.get("target") or 0) == int(default_port):
                    return [{"service": str(svc_name), "port": int(default_port), "paths": ["/"]}]
            for exp in svc_def.get("expose") or []:
                if str(exp).split("/", 1)[0] == str(default_port):
                    return [{"service": str(svc_name), "port": int(default_port), "paths": ["/"]}]
        first_svc = next(iter(services_meta.keys()))
        return [{"service": str(first_svc), "port": int(default_port), "paths": ["/"]}]

    return []


def _render_compose_override_yaml(
    *,
    service_bindings: list[tuple[str, str]],
    caddy_labels_service: Optional[str] = None,
    route_host: Optional[str] = None,
    generated_route_host: Optional[str] = None,
    port: int = 3000,
    tls_email: Optional[str] = None,
    attach_ingress_network: bool = False,
    override_logxal_net_target: Optional[str] = None,
    service_resource_limits: Optional[dict[str, tuple[str, int]]] = None,
) -> str:
    """Render minimal `docker-compose.logxal-proxy.yml` override cleanly using stdlib strings."""
    svc_blocks: dict[str, list[str]] = {}
    for svc_name, bind_spec in service_bindings:
        if not _COMPOSE_SVC_RE.match(svc_name):
            raise ValueError(f"Unsafe service name: {svc_name!r}")
        svc_blocks.setdefault(svc_name, []).extend(["    ports:", f'      - "{bind_spec}"'])

    if service_resource_limits:
        for svc_name, (mem_lim, pids_lim) in service_resource_limits.items():
            if not _COMPOSE_SVC_RE.match(svc_name):
                continue
            lines = svc_blocks.setdefault(svc_name, [])
            if mem_lim and _MEM_LIMIT_RE.match(mem_lim):
                lines.append(f"    mem_limit: {mem_lim}")
            if pids_lim and int(pids_lim) > 0:
                lines.append(f"    pids_limit: {int(pids_lim)}")

    if caddy_labels_service and (route_host or generated_route_host):
        if not _COMPOSE_SVC_RE.match(caddy_labels_service):
            raise ValueError(f"Unsafe service name: {caddy_labels_service!r}")
        lines = svc_blocks.setdefault(caddy_labels_service, [])
        lines.append("    labels:")
        for lbl_k, lbl_v in _build_caddy_docker_labels(
            route_host=route_host,
            generated_route_host=generated_route_host,
            port=int(port),
            tls_email=tls_email,
        ):
            lines.append(f'      {lbl_k}: "{lbl_v}"')
        if attach_ingress_network:
            lines.extend(["    networks:", f"      - {INGRESS_NETWORK}"])

    out_lines: list[str] = []
    if svc_blocks:
        out_lines.append("services:")
        for svc_name, slines in svc_blocks.items():
            out_lines.append(f"  {svc_name}:")
            out_lines.extend(slines)
    if override_logxal_net_target:
        out_lines.extend([
            "networks:",
            f"  {INGRESS_NETWORK}:",
            "    external: true",
            f"    name: {override_logxal_net_target}",
        ])
    elif attach_ingress_network:
        out_lines.extend(["networks:", f"  {INGRESS_NETWORK}:", "    external: true"])
    return "\n".join(out_lines) + "\n"


async def _compose_host_proxy_cutover(
    *,
    app_name: str,
    app_root: str,
    compose_path: str,
    project_name: str,
    port: int,
    route_host: Optional[str],
    tls_email: Optional[str],
    proxy_mode: Optional[str],
    ingress_routes: Optional[list[dict]],
    compose_service: Optional[str],
    env_file_content: Optional[str],
    pull_first: bool,
    wait_healthy: bool,
    healthcheck_timeout_s: int,
    is_custom_domain: bool,
    generated_route_host: Optional[str] = None,
    memory_limit: Optional[str] = None,
    cancel_event: Optional[asyncio.Event] = None,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
) -> dict:
    """Bring up a Compose / Marketplace stack cleanly under `caddy_docker`, `nginx_host`, `caddy_host`, or `direct`."""
    cancel_kw: dict[str, Any] = {"cancel_event": cancel_event} if cancel_event is not None else {}
    has_any_host = bool(route_host or generated_route_host)
    is_custom = is_custom_domain or bool(route_host and not _is_generated_domain_host(route_host))
    eff_mode, host_owner = await resolve_effective_proxy_mode(
        proxy_mode,
        has_route_host=has_any_host,
        is_custom_domain=is_custom,
    )

    isolated_net_target: Optional[str] = None
    if eff_mode == "caddy_docker":
        await bootstrap_proxy(tls_email=tls_email, on_log=on_log)
    else:
        # Isolate multi-app Compose stacks on non-caddy_docker hosts into per-app bridges
        isolated_net = f"logxal-app-{app_name}"[:63]
        await _run_exec(["docker", "network", "create", isolated_net], timeout=15)
        def _read_compose_for_net(path: str = compose_path) -> str:
            with open(path, "r", encoding="utf-8", errors="ignore") as _cf:
                return _cf.read()

        try:
            raw_compose_txt = await asyncio.to_thread(_read_compose_for_net)
            if re.search(rf"^\s*{re.escape(INGRESS_NETWORK)}\s*:", raw_compose_txt, re.MULTILINE):
                isolated_net_target = isolated_net
        except OSError:
            pass

    services_meta = await _inspect_compose_services_meta(app_root, compose_path)
    targets = _infer_compose_ingress_targets(
        services_meta=services_meta,
        requested_routes=ingress_routes,
        default_port=port,
        compose_service=compose_service,
    )

    override_path = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
    allocated_by_key: dict[tuple[str, int], int] = {}
    service_bindings: list[tuple[str, str]] = []
    caddy_target_svc: Optional[str] = None
    attach_net = False

    if eff_mode in {"nginx_host", "caddy_host"} and has_any_host:
        used_lp: set[int] = set()
        for t in targets:
            svc_name = t["service"]
            c_port = int(t["port"])
            already_published = None
            svc_def = services_meta.get(svc_name) if isinstance(services_meta, dict) else None
            if isinstance(svc_def, dict):
                for p_entry in svc_def.get("ports") or []:
                    if isinstance(p_entry, dict) and int(p_entry.get("target") or 0) == c_port and p_entry.get("published"):
                        raw_pub = str(p_entry["published"]).strip().split("-", 1)[0]
                        if raw_pub.isdigit():
                            already_published = int(raw_pub)
                            break
            if already_published:
                allocated_by_key[(svc_name, c_port)] = already_published
            else:
                lp = await _allocate_free_loopback_port(exclude=used_lp)
                used_lp.add(lp)
                allocated_by_key[(svc_name, c_port)] = lp
                service_bindings.append((svc_name, f"127.0.0.1:{lp}:{c_port}"))
    elif eff_mode == "direct" and targets:
        t0 = targets[0]
        svc_def = services_meta.get(t0["service"]) if isinstance(services_meta, dict) else None
        has_ports = bool(isinstance(svc_def, dict) and (svc_def.get("ports") or []))
        if not has_ports:
            service_bindings.append((t0["service"], f"{port}:{t0['port']}"))
            allocated_by_key[(t0["service"], int(t0["port"]))] = int(port)
    elif eff_mode == "caddy_docker" and has_any_host and targets:
        # Inject Caddy labels only if base compose lacks `caddy` labels
        t0 = targets[0]
        svc_def = services_meta.get(t0["service"]) if isinstance(services_meta, dict) else None
        labels = svc_def.get("labels") if isinstance(svc_def, dict) else None
        has_caddy_lbl = isinstance(labels, dict) and any(str(k).startswith("caddy") for k in labels)
        if not has_caddy_lbl:
            caddy_target_svc = t0["service"]
            nets = svc_def.get("networks") if isinstance(svc_def, dict) else None
            attach_net = not (isinstance(nets, dict) and INGRESS_NETWORK in nets)

    service_resource_limits: dict[str, tuple[str, int]] = {}
    if memory_limit and _MEM_LIMIT_RE.match(memory_limit) and isinstance(services_meta, dict):
        for sname, sdef in services_meta.items():
            if not isinstance(sdef, dict) or not _COMPOSE_SVC_RE.match(str(sname)):
                continue
            has_mem = bool(sdef.get("mem_limit") or (sdef.get("deploy") or {}).get("resources", {}).get("limits", {}).get("memory"))
            if not has_mem:
                service_resource_limits[str(sname)] = (memory_limit, 512)

    use_override = bool(service_bindings or caddy_target_svc or isolated_net_target or service_resource_limits)
    if use_override:
        ov_yaml = _render_compose_override_yaml(
            service_bindings=service_bindings,
            caddy_labels_service=caddy_target_svc,
            route_host=route_host,
            generated_route_host=generated_route_host,
            port=targets[0]["port"] if targets else port,
            tls_email=tls_email,
            attach_ingress_network=attach_net,
            override_logxal_net_target=isolated_net_target,
            service_resource_limits=service_resource_limits or None,
        )
        atomic_write_text(override_path, ov_yaml, mode=0o600)
    elif os.path.lexists(override_path):
        try:
            os.unlink(override_path)
        except OSError:
            pass

    tmp_env_path: Optional[str] = None
    try:
        base_cmd = ["docker", "compose", "-p", project_name, "-f", compose_path]
        if use_override:
            base_cmd.extend(["-f", override_path])
        if env_file_content and env_file_content.strip():
            tmp_env_path = _write_secure_temp_file(env_file_content, prefix=f"logxal_cmp_{app_name}_")
            base_cmd.extend(["--env-file", tmp_env_path])

        if pull_first:
            if on_log:
                await on_log(f"[marketplace] Pulling container images for {app_name} (large images may take a few minutes)...\n")
            rc_pull, out_pull = await _run_exec([*base_cmd, "pull"], cwd=app_root, timeout=1200, on_log=on_log, **cancel_kw)
            if rc_pull != 0:
                raise RuntimeError(f"Template image pull failed (exit {rc_pull}): {out_pull[-800:]}")

        up_cmd = [*base_cmd, "up", "-d", "--remove-orphans"]
        up_timeout = max(30, min(int(healthcheck_timeout_s or 90), 600))
        if wait_healthy:
            if on_log:
                await on_log(f"[marketplace] Starting {app_name} stack with healthcheck wait ({up_timeout}s)...\n")
            up_cmd.extend(["--wait", "--wait-timeout", str(up_timeout)])
            cmd_timeout = up_timeout + 120
        else:
            cmd_timeout = 300

        rc_up, out_up = await _run_exec(up_cmd, cwd=app_root, timeout=cmd_timeout, on_log=on_log, **cancel_kw)
        if rc_up != 0:
            _, ps_out = await _run_exec([*base_cmd, "ps"], cwd=app_root, timeout=15)
            detail = f"{out_up[-1200:]}\n{ps_out}".strip()
            if wait_healthy:
                raise RuntimeError(f"Template stack failed to become healthy (exit {rc_up}): {detail}")
            raise RuntimeError(f"docker compose up failed:\n{detail}")
    finally:
        if tmp_env_path:
            _shred_file(tmp_env_path)

    proxy_meta: dict = {
        "proxy_mode": eff_mode,
        "detected_proxy": host_owner,
        "ssl_active": False,
        "effective_url": None,
        "ssl_warning": None,
        "upstream_ports": {},
    }

    if eff_mode == "caddy_docker" and has_any_host:
        primary_host = route_host or generated_route_host
        if primary_host is None:
            raise RuntimeError("Primary route host missing for caddy_docker deployment")
        ok_tls, issuer_tls, err_tls = await _wait_for_https_certificate(primary_host, attempts=2, delay_s=1.5)
        proxy_meta["ssl_active"] = ok_tls
        proxy_meta["ssl_issuer"] = issuer_tls
        proxy_meta["effective_url"] = f"https://{primary_host}" if ok_tls else f"http://{primary_host}"
        proxy_meta["ssl_warning"] = None if ok_tls else (err_tls or "HTTPS certificate provisioning pending")
        if generated_route_host and generated_route_host != primary_host:
            ok_gen, issuer_gen, err_gen = await _wait_for_https_certificate(generated_route_host, attempts=2, delay_s=1.0)
            proxy_meta["generated_ssl_active"] = ok_gen
            proxy_meta["generated_ssl_issuer"] = issuer_gen
            proxy_meta["generated_ssl_warning"] = None if ok_gen else (err_gen or "HTTPS certificate provisioning pending")
        elif generated_route_host == primary_host:
            proxy_meta["generated_ssl_active"] = ok_tls
            proxy_meta["generated_ssl_issuer"] = issuer_tls
            proxy_meta["generated_ssl_warning"] = proxy_meta["ssl_warning"]
    elif eff_mode in {"nginx_host", "caddy_host"} and has_any_host:
        resolved_routes: list[dict] = []
        for t in targets:
            svc_name = t["service"]
            c_port = int(t["port"])
            live_hp = await _inspect_compose_service_host_port(
                project_name,
                svc_name,
                c_port,
                app_root=app_root,
                compose_path=compose_path,
                override_path=override_path if use_override else None,
            )
            up_port = live_hp or allocated_by_key.get((svc_name, c_port))
            if not up_port:
                raise RuntimeError(
                    f"Could not resolve loopback host port for compose service '{svc_name}:{c_port}'."
                )
            proxy_meta["upstream_ports"][svc_name] = up_port
            resolved_routes.append({"port": up_port, "paths": t["paths"]})
        if not resolved_routes:
            # Fallback if compose metadata couldn't be inspected
            fallback_lp = allocated_by_key.get(("app", port), port)
            resolved_routes = [{"port": fallback_lp, "paths": ["/"]}]
        proxy_res = await _provision_host_proxy_site(
            proxy_mode=eff_mode,
            app_name=app_name,
            route_host=route_host,
            generated_route_host=generated_route_host,
            routes=resolved_routes,
            tls_email=tls_email,
            on_log=on_log,
        )
        proxy_meta.update(proxy_res)

    return proxy_meta


async def _find_running_compose_host_routes(
    *,
    app_name: str,
    app_root: str,
    ingress_routes: Optional[list[dict]],
    port: int,
    compose_service: Optional[str],
) -> list[dict]:
    """Discover already-running host loopback ports for a Compose / Marketplace deployment."""
    compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None
    if not compose_path:
        return []
    services_meta = await _inspect_compose_services_meta(app_root, compose_path)
    targets = _infer_compose_ingress_targets(
        services_meta=services_meta,
        requested_routes=ingress_routes,
        default_port=port,
        compose_service=compose_service,
    )
    override_path_cand = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
    override_path = override_path_cand if os.path.isfile(override_path_cand) else None
    for proj in (f"logxal-{app_name}", app_name):
        resolved: list[dict] = []
        for t in targets:
            hp = await _inspect_compose_service_host_port(
                proj,
                t["service"],
                int(t["port"]),
                app_root=app_root,
                compose_path=compose_path,
                override_path=override_path,
            )
            if hp:
                resolved.append({"port": hp, "paths": t["paths"]})
        if resolved and len(resolved) == len(targets):
            return resolved
    return []


async def execute_deploy_job(
    job: dict,
    *,
    on_log: Optional[Callable[[str], Awaitable[None]]] = None,
    cancel_event: Optional[asyncio.Event] = None,
) -> CommandResult:
    """Entry point for structured `deploy_job` commands received by poller.py."""
    executed_at = datetime.now(timezone.utc).isoformat()
    start = time.monotonic()

    try:
        action = str(job.get("action") or "").strip()
        if action == "bootstrap_proxy":
            res = await bootstrap_proxy(on_log=on_log)
            return CommandResult(
                exit_code=0,
                stdout=json.dumps(res),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        app_name = validate_app_name(str(job.get("app_name") or ""))

        if action == "stop_app":
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            for cname in (f"logxal-{app_name}-blue", f"logxal-{app_name}-green"):
                await _run_exec(["docker", "stop", "-t", "10", cname], timeout=20)
                await _run_exec(["docker", "rm", "-f", cname], timeout=15)
            compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None
            if compose_path:
                override_path = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
                compose_files = ["-f", compose_path]
                if os.path.isfile(override_path):
                    compose_files.extend(["-f", override_path])
                for proj in (app_name, f"logxal-{app_name}"):
                    await _run_exec(["docker", "compose", "-p", proj, *compose_files, "down"], cwd=app_root, timeout=120)
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"stopped": True, "app_name": app_name}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "destroy_app":
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            for cname in (f"logxal-{app_name}-blue", f"logxal-{app_name}-green"):
                await _run_exec(["docker", "rm", "-f", cname], timeout=20)
            compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None
            if compose_path:
                override_path = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
                compose_files = ["-f", compose_path]
                if os.path.isfile(override_path):
                    compose_files.extend(["-f", override_path])
                for proj in (app_name, f"logxal-{app_name}"):
                    await _run_exec(
                        ["docker", "compose", "-p", proj, *compose_files, "down", "--rmi", "local", "--volumes", "--remove-orphans"],
                        cwd=app_root,
                        timeout=180,
                    )
            await _run_exec(["docker", "network", "rm", f"logxal-app-{app_name}"[:63]], timeout=15)
            rc_imgs, imgs_out = await _run_exec(
                ["docker", "image", "ls", f"logxal/{app_name}", "--format", "{{.Repository}}:{{.Tag}}"],
                timeout=20,
            )
            if rc_imgs == 0:
                for tag in imgs_out.splitlines():
                    t = tag.strip()
                    if t and _IMAGE_TAG_RE.match(t):
                        await _run_exec(["docker", "rmi", "-f", t], timeout=30)
            await _cleanup_host_proxy_routes(
                app_name=app_name,
                domain=job.get("domain"),
            )
            gen_dom_cleanup = job.get("generated_domain")
            if gen_dom_cleanup and gen_dom_cleanup != job.get("domain"):
                await _cleanup_host_proxy_routes(
                    app_name=app_name,
                    domain=gen_dom_cleanup,
                )
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"destroyed": True, "app_name": app_name}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "runtime_logs":
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            tail = max(20, min(int(job.get("tail") or 200), 1000))
            req_service = str(job.get("service") or "").strip()
            if req_service and not _COMPOSE_SVC_RE.match(req_service):
                raise ValueError(f"Invalid service name: {req_service!r}")
            active_slot_hint = "green" if job.get("active_slot") == "green" else "blue"
            compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None
            logs_text = ""
            log_source = ""
            if compose_path and (job.get("is_template") or job.get("stack_type") == "docker_compose"):
                override_path = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
                compose_files = ["-f", compose_path]
                if os.path.isfile(override_path):
                    compose_files.extend(["-f", override_path])
                proj_order = (f"logxal-{app_name}", app_name) if job.get("is_template") else (app_name, f"logxal-{app_name}")
                for proj in proj_order:
                    cmd = ["docker", "compose", "-p", proj, *compose_files, "logs", "--tail", str(tail), "--no-color", "--timestamps"]
                    if req_service:
                        cmd.append(req_service)
                    rc_l, out_l = await _run_exec(cmd, cwd=app_root, timeout=30)
                    if rc_l == 0 and out_l.strip():
                        logs_text = out_l[-65536:]
                        log_source = f"compose:{proj}"
                        break
            if not logs_text:
                for cand_slot in (active_slot_hint, "green" if active_slot_hint == "blue" else "blue"):
                    cname = f"logxal-{app_name}-{cand_slot}"
                    rc_insp, _ = await _run_exec(["docker", "inspect", "-f", "{{.Id}}", cname], timeout=10)
                    if rc_insp == 0:
                        rc_l, out_l = await _run_exec(["docker", "logs", "--tail", str(tail), "--timestamps", cname], timeout=30)
                        if rc_l == 0:
                            logs_text = out_l[-65536:]
                            log_source = f"container:{cname}"
                            break
            if not logs_text:
                rc_l, out_l = await _run_exec(["docker", "logs", "--tail", str(tail), "--timestamps", app_name], timeout=30)
                if rc_l == 0:
                    logs_text = out_l[-65536:]
                    log_source = f"container:{app_name}"
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"logs": logs_text, "source": log_source or "none", "tail": tail}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "restart_app":
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            req_service = str(job.get("service") or "").strip()
            if req_service and not _COMPOSE_SVC_RE.match(req_service):
                raise ValueError(f"Invalid service name: {req_service!r}")
            active_slot_hint = "green" if job.get("active_slot") == "green" else "blue"
            compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None
            restarted_target = ""
            if compose_path and (job.get("is_template") or job.get("stack_type") == "docker_compose"):
                override_path = os.path.join(app_root, "docker-compose.logxal-proxy.yml")
                compose_files = ["-f", compose_path]
                if os.path.isfile(override_path):
                    compose_files.extend(["-f", override_path])
                proj_order = (f"logxal-{app_name}", app_name) if job.get("is_template") else (app_name, f"logxal-{app_name}")
                for proj in proj_order:
                    cmd = ["docker", "compose", "-p", proj, *compose_files, "restart", "-t", "10"]
                    if req_service:
                        cmd.append(req_service)
                    rc_r, _ = await _run_exec(cmd, cwd=app_root, timeout=90)
                    if rc_r == 0:
                        restarted_target = f"compose:{proj}"
                        break
            if not restarted_target:
                for cand_slot in (active_slot_hint, "green" if active_slot_hint == "blue" else "blue"):
                    cname = f"logxal-{app_name}-{cand_slot}"
                    rc_insp, _ = await _run_exec(["docker", "inspect", "-f", "{{.Id}}", cname], timeout=10)
                    if rc_insp == 0:
                        rc_r, out_r = await _run_exec(["docker", "restart", "-t", "10", cname], timeout=60)
                        if rc_r != 0:
                            raise RuntimeError(f"Failed to restart {cname}: {out_r[-500:]}")
                        restarted_target = f"container:{cname}"
                        break
            if not restarted_target:
                rc_r, out_r = await _run_exec(["docker", "restart", "-t", "10", app_name], timeout=60)
                if rc_r != 0:
                    raise RuntimeError(f"No running container found to restart for {app_name}: {out_r[-500:]}")
                restarted_target = f"container:{app_name}"
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"restarted": True, "target": restarted_target, "app_name": app_name}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        memory_limit = str(job.get("memory_limit") or "1280m").strip()
        if not _MEM_LIMIT_RE.match(memory_limit):
            raise ValueError(f"Invalid memory_limit: {memory_limit!r}")
        cpu_limit = max(0.5, min(float(job.get("cpu_limit") or 1.5), 64.0))
        port = int(job.get("port") or 3000)
        if not (1 <= port <= 65535):
            raise ValueError(f"Invalid port: {port}")
        route_host = validate_route_host(job.get("route_host"))
        generated_route_host = validate_route_host(job.get("generated_route_host"))
        old_domain = validate_route_host(job.get("old_domain"))
        tls_email = validate_tls_email(job.get("tls_email"))
        proxy_mode = job.get("proxy_mode")
        ingress_routes = job.get("ingress_routes")
        compose_service = job.get("compose_service")
        is_custom_domain = bool(job.get("is_custom_domain"))
        active_slot = "green" if job.get("active_slot") == "green" else "blue"
        healthcheck_path = validate_healthcheck_path(job.get("healthcheck_path"))
        healthcheck_timeout_s = max(5, min(int(job.get("healthcheck_timeout_s") or 30), 600))
        env_file_content = job.get("env_file_content")

        if action == "probe_or_retry_ssl":
            target_host = route_host or generated_route_host
            if not target_host:
                raise ValueError("probe_or_retry_ssl requires route_host or generated_route_host")
            eff_mode, host_owner = await resolve_effective_proxy_mode(
                proxy_mode,
                has_route_host=True,
                is_custom_domain=False,
            )
            if eff_mode == "nginx_host":
                acme_root = _ensure_acme_webroot()
                ready, err = await _attempt_certbot_webroot(
                    target_host,
                    acme_root=acme_root,
                    tls_email=tls_email,
                    on_log=on_log,
                )
                if ready:
                    # Upgrade Nginx config in place if live container or Compose/Marketplace loopback port is discoverable
                    live_routes: Optional[list[dict]] = None
                    for cand_slot in (active_slot, "green" if active_slot == "blue" else "blue"):
                        hp = await _inspect_container_loopback_port(f"logxal-{app_name}-{cand_slot}", port)
                        if hp:
                            live_routes = [{"port": hp, "paths": ["/"]}]
                            break
                    if not live_routes:
                        app_root_ssl = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
                        live_routes = await _find_running_compose_host_routes(
                            app_name=app_name,
                            app_root=app_root_ssl,
                            ingress_routes=ingress_routes,
                            port=port,
                            compose_service=compose_service,
                        )
                    if live_routes:
                        await _provision_nginx_site(
                            app_name=app_name,
                            route_host=route_host or target_host,
                            generated_route_host=generated_route_host,
                            routes=live_routes,
                            tls_email=tls_email,
                            on_log=on_log,
                        )
                probe_payload = {
                    "proxy_mode": eff_mode,
                    "detected_proxy": host_owner,
                    "route_host": target_host,
                    "ssl_active": ready,
                    "ssl_issuer": "Let's Encrypt" if ready else None,
                    "ssl_warning": None if ready else (err or "HTTPS certificate issuance pending"),
                    "effective_url": f"https://{target_host}" if ready else f"http://{target_host}",
                }
            else:
                ok_tls, issuer_tls, err_tls = await _wait_for_https_certificate(target_host, attempts=2, delay_s=1.0)
                probe_payload = {
                    "proxy_mode": eff_mode,
                    "detected_proxy": host_owner,
                    "route_host": target_host,
                    "ssl_active": ok_tls,
                    "ssl_issuer": issuer_tls,
                    "ssl_warning": None if ok_tls else (err_tls or "HTTPS certificate issuance pending"),
                    "effective_url": f"https://{target_host}" if ok_tls else f"http://{target_host}",
                }
            return CommandResult(
                exit_code=0,
                stdout=json.dumps(probe_payload),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "build_and_cutover":
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            image_tag = validate_image_tag(str(job.get("image_tag") or ""))
            stack_type = str(job.get("stack_type") or "railpack")
            node_options = validate_node_options(job.get("node_options"))

            mode = await _build_image(
                app_name=app_name,
                app_root=app_root,
                image_tag=image_tag,
                stack_type=stack_type,
                memory_limit=memory_limit,
                cpu_limit=cpu_limit,
                node_options=node_options,
                env_file_content=env_file_content,
                on_log=on_log,
                cancel_event=cancel_event,
            )

            if mode == "compose":
                compose_path = _find_compose_file(app_root)
                if not compose_path:
                    raise ValueError(f"No compose file found in {app_root}")
                proxy_res = await _compose_host_proxy_cutover(
                    app_name=app_name,
                    app_root=app_root,
                    compose_path=compose_path,
                    project_name=app_name,
                    port=port,
                    route_host=route_host,
                    generated_route_host=generated_route_host,
                    tls_email=tls_email,
                    proxy_mode=proxy_mode,
                    ingress_routes=ingress_routes,
                    compose_service=compose_service,
                    env_file_content=env_file_content,
                    pull_first=False,
                    wait_healthy=False,
                    healthcheck_timeout_s=healthcheck_timeout_s,
                    is_custom_domain=is_custom_domain,
                    on_log=on_log,
                )
                result_payload = {
                    "build_mode": "compose",
                    "active_slot": active_slot,
                    "route_host": route_host,
                    **proxy_res,
                }
            else:
                cutover = await _blue_green_cutover(
                    app_name=app_name,
                    image_tag=image_tag,
                    port=port,
                    active_slot=active_slot,
                    route_host=route_host,
                    generated_route_host=generated_route_host,
                    tls_email=tls_email,
                    env_file_content=env_file_content,
                    memory_limit=memory_limit,
                    cpu_limit=cpu_limit,
                    healthcheck_path=healthcheck_path,
                    healthcheck_timeout_s=healthcheck_timeout_s,
                    proxy_mode=proxy_mode,
                    is_custom_domain=is_custom_domain,
                    on_log=on_log,
                )
                result_payload = {"build_mode": mode, **cutover}

            return CommandResult(
                exit_code=0,
                stdout=json.dumps(result_payload),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "rollback_cached_image":
            image_tag = validate_image_tag(str(job.get("image_tag") or ""))
            rc_insp, _ = await _run_exec(["docker", "image", "inspect", image_tag], timeout=15)
            if rc_insp != 0:
                return CommandResult(
                    exit_code=0,
                    stdout=json.dumps({"fast_rollback": False, "reason": "image_missing", "image_tag": image_tag}),
                    stderr="",
                    executed_at=executed_at,
                    execution_duration_ms=int((time.monotonic() - start) * 1000),
                    success=True,
                )
            cutover = await _blue_green_cutover(
                app_name=app_name,
                image_tag=image_tag,
                port=port,
                active_slot=active_slot,
                route_host=route_host,
                generated_route_host=generated_route_host,
                tls_email=tls_email,
                env_file_content=env_file_content,
                memory_limit=memory_limit,
                cpu_limit=cpu_limit,
                healthcheck_path=healthcheck_path,
                healthcheck_timeout_s=healthcheck_timeout_s,
                proxy_mode=proxy_mode,
                is_custom_domain=is_custom_domain,
                on_log=on_log,
            )
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"fast_rollback": True, **cutover}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "update_route":
            is_custom = is_custom_domain or bool(route_host and not _is_generated_domain_host(route_host))
            eff_mode, host_owner = await resolve_effective_proxy_mode(
                proxy_mode,
                has_route_host=bool(route_host or generated_route_host),
                is_custom_domain=is_custom,
            )
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            compose_path = _find_compose_file(app_root) if os.path.isdir(app_root) else None

            if eff_mode in {"nginx_host", "caddy_host"}:
                if route_host is None and generated_route_host is None:
                    await _cleanup_host_proxy_routes(app_name=app_name, domain=old_domain)
                    route_payload = {
                        "route_updated": True,
                        "proxy_mode": eff_mode,
                        "detected_proxy": host_owner,
                        "route_host": None,
                        "ssl_active": False,
                    }
                else:
                    # 1. Try in-place reload on existing Blue/Green container loopback port (zero restart)
                    live_routes: Optional[list[dict]] = None
                    for cand_slot in (active_slot, "green" if active_slot == "blue" else "blue"):
                        cname = f"logxal-{app_name}-{cand_slot}"
                        hp = await _inspect_container_loopback_port(cname, port)
                        if hp:
                            live_routes = [{"port": hp, "paths": ["/"]}]
                            active_slot = cand_slot
                            break
                    # 2. Try Compose / Marketplace running loopback ports
                    if not live_routes and compose_path:
                        live_routes = await _find_running_compose_host_routes(
                            app_name=app_name,
                            app_root=app_root,
                            ingress_routes=ingress_routes,
                            port=port,
                            compose_service=compose_service,
                        )
                    compose_content = job.get("compose_content")
                    compose_changed = False
                    if compose_path and isinstance(compose_content, str) and compose_content.strip():
                        def _read_existing_compose(path: str = compose_path) -> str:
                            with open(path, "r", encoding="utf-8") as cf_read:
                                return cf_read.read()

                        try:
                            existing_compose = await asyncio.to_thread(_read_existing_compose)
                        except OSError:
                            existing_compose = ""
                        if existing_compose != compose_content:
                            compose_changed = True
                    if live_routes and not compose_changed:
                        proxy_res = await _provision_host_proxy_site(
                            proxy_mode=eff_mode,
                            app_name=app_name,
                            route_host=route_host,
                            generated_route_host=generated_route_host,
                            routes=live_routes,
                            tls_email=tls_email,
                            on_log=on_log,
                        )
                        if old_domain and old_domain != route_host and await _certbot_cert_present(old_domain):
                            await _run_privileged_op(
                                "op_ssltls.sh",
                                "delete",
                                "--cert-name",
                                old_domain,
                                "--non-interactive",
                                timeout=60,
                            )
                        route_payload = {
                            "route_updated": True,
                            "active_slot": active_slot,
                            "route_host": route_host,
                            **proxy_res,
                        }
                    elif compose_path:
                        compose_content = job.get("compose_content")
                        if isinstance(compose_content, str) and compose_content.strip():
                            await _write_validated_compose_file(compose_path, compose_content, app_root)
                        project_guess = f"logxal-{app_name}" if job.get("is_template") else app_name
                        proxy_res = await _compose_host_proxy_cutover(
                            app_name=app_name,
                            app_root=app_root,
                            compose_path=compose_path,
                            project_name=project_guess,
                            port=port,
                            route_host=route_host,
                            generated_route_host=generated_route_host,
                            tls_email=tls_email,
                            proxy_mode=eff_mode,
                            ingress_routes=ingress_routes,
                            compose_service=compose_service,
                            env_file_content=str(job.get("_secret_env_file_content") or env_file_content or ""),
                            pull_first=False,
                            wait_healthy=True,
                            healthcheck_timeout_s=healthcheck_timeout_s,
                            is_custom_domain=is_custom,
                            on_log=on_log,
                        )
                        route_payload = {
                            "route_updated": True,
                            "active_slot": active_slot,
                            "route_host": route_host,
                            **proxy_res,
                        }
                    else:
                        image_tag = validate_image_tag(str(job.get("image_tag") or ""))
                        cutover = await _blue_green_cutover(
                            app_name=app_name,
                            image_tag=image_tag,
                            port=port,
                            active_slot=active_slot,
                            route_host=route_host,
                            generated_route_host=generated_route_host,
                            tls_email=tls_email,
                            env_file_content=env_file_content,
                            memory_limit=memory_limit,
                            cpu_limit=cpu_limit,
                            healthcheck_path=healthcheck_path,
                            healthcheck_timeout_s=healthcheck_timeout_s,
                            proxy_mode=eff_mode,
                            is_custom_domain=is_custom,
                            on_log=on_log,
                        )
                        route_payload = {"route_updated": True, **cutover}
                return CommandResult(
                    exit_code=0,
                    stdout=json.dumps(route_payload),
                    stderr="",
                    executed_at=executed_at,
                    execution_duration_ms=int((time.monotonic() - start) * 1000),
                    success=True,
                )

            if compose_path and (job.get("is_template") or not _IMAGE_TAG_RE.match(str(job.get("image_tag") or ""))):
                compose_content = job.get("compose_content")
                if isinstance(compose_content, str) and compose_content.strip():
                    await _write_validated_compose_file(compose_path, compose_content, app_root)
                project_guess = f"logxal-{app_name}" if job.get("is_template") else app_name
                proxy_res = await _compose_host_proxy_cutover(
                    app_name=app_name,
                    app_root=app_root,
                    compose_path=compose_path,
                    project_name=project_guess,
                    port=port,
                    route_host=route_host,
                    generated_route_host=generated_route_host,
                    tls_email=tls_email,
                    proxy_mode=eff_mode,
                    ingress_routes=ingress_routes,
                    compose_service=compose_service,
                    env_file_content=str(job.get("_secret_env_file_content") or env_file_content or ""),
                    pull_first=False,
                    wait_healthy=True,
                    healthcheck_timeout_s=healthcheck_timeout_s,
                    is_custom_domain=is_custom,
                    cancel_event=cancel_event,
                    on_log=on_log,
                )
                return CommandResult(
                    exit_code=0,
                    stdout=json.dumps({"route_updated": True, "route_host": route_host, **proxy_res}),
                    stderr="",
                    executed_at=executed_at,
                    execution_duration_ms=int((time.monotonic() - start) * 1000),
                    success=True,
                )

            image_tag = validate_image_tag(str(job.get("image_tag") or ""))
            cutover = await _blue_green_cutover(
                app_name=app_name,
                image_tag=image_tag,
                port=port,
                active_slot=active_slot,
                route_host=route_host,
                generated_route_host=generated_route_host,
                tls_email=tls_email,
                env_file_content=env_file_content,
                memory_limit=memory_limit,
                cpu_limit=cpu_limit,
                healthcheck_path=healthcheck_path,
                healthcheck_timeout_s=healthcheck_timeout_s,
                proxy_mode=proxy_mode,
                is_custom_domain=is_custom,
                on_log=on_log,
            )
            return CommandResult(
                exit_code=0,
                stdout=json.dumps({"route_updated": True, **cutover}),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        if action == "deploy_template":
            compose_content = str(job.get("compose_content") or "")
            if not compose_content.strip() or len(compose_content) > 256 * 1024:
                raise ValueError("Invalid or oversized compose_content for template deployment")
            app_root = validate_app_root(str(job.get("app_root") or f"{APPS_ROOT}/{app_name}"))
            os.makedirs(app_root, exist_ok=True)

            compose_path = os.path.join(app_root, "docker-compose.yml")
            await _write_validated_compose_file(compose_path, compose_content, app_root)

            secret_env = str(job.get("_secret_env_file_content") or env_file_content or "")
            proxy_res = await _compose_host_proxy_cutover(
                app_name=app_name,
                app_root=app_root,
                compose_path=compose_path,
                project_name=f"logxal-{app_name}",
                port=port,
                route_host=route_host,
                generated_route_host=generated_route_host,
                tls_email=tls_email,
                proxy_mode=proxy_mode,
                ingress_routes=ingress_routes,
                compose_service=compose_service,
                env_file_content=secret_env,
                pull_first=True,
                wait_healthy=True,
                healthcheck_timeout_s=healthcheck_timeout_s,
                is_custom_domain=is_custom_domain,
                memory_limit=memory_limit,
                cancel_event=cancel_event,
                on_log=on_log,
            )

            return CommandResult(
                exit_code=0,
                stdout=json.dumps({
                    "engine": "template",
                    "app_name": app_name,
                    "route_host": route_host,
                    **proxy_res,
                }),
                stderr="",
                executed_at=executed_at,
                execution_duration_ms=int((time.monotonic() - start) * 1000),
                success=True,
            )

        raise ValueError(f"Unsupported deploy_job action: {action!r}")

    except Exception as exc:
        safe_err = scrub_secrets(str(exc))
        logger.error("deploy_job_failed", error=safe_err)
        return CommandResult(
            exit_code=1,
            stdout="",
            stderr=safe_err,
            executed_at=executed_at,
            execution_duration_ms=int((time.monotonic() - start) * 1000),
            success=False,
            error="deploy_job_error",
        )
