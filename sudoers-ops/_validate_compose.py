#!/usr/bin/env python3
"""
Root-owned Docker Compose policy validator for logxal-agent sudoers-ops.

Enforces fail-closed confinement on Compose YAML files before `op_docker_deploy.sh`
executes `docker compose`. Blocks host namespace sharing, privileged containers,
capabilities/devices/sysctls/security_opt, shared mount propagation, docker.sock
mounts, variable interpolation in security-critical fields, and any bind-mount,
build context, secret, config, include, extends, or env_file path escaping
managed deployment roots (/opt/logxal-apps, /opt/logxal-proxy).
"""

from __future__ import annotations

import argparse
import os
import stat
import sys
from typing import Any

try:
    import yaml
except Exception as exc:  # pragma: no cover - fail-closed if PyYAML unavailable
    yaml = None  # type: ignore[assignment]
    _YAML_IMPORT_ERR = exc
else:
    _YAML_IMPORT_ERR = None


MANAGED_ROOTS: tuple[str, ...] = (
    "/opt/logxal-apps",
    "/opt/logxal-proxy",
)

ENV_FILE_TMP_ROOTS: tuple[str, ...] = (
    "/var/lib/logxal/tmp",
    "/tmp",  # nosec B108  # noqa: S108
    "/private/tmp",
)

FORBIDDEN_PROPAGATION = {"shared", "rshared", "slave", "rslave"}

FORBIDDEN_NON_EMPTY_KEYS = (
    "cap_add",
    "devices",
    "device_cgroup_rules",
    "security_opt",
    "sysctls",
    "volumes_from",
    "cgroup_parent",
)

HOST_NAMESPACE_KEYS = (
    "pid",
    "ipc",
    "uts",
    "userns_mode",
    "cgroup",
)

REMOTE_URL_PREFIXES = (
    "http://",
    "https://",
    "git://",
    "ssh://",
    "github.com/",
    "git@",
)


class ComposeValidationError(Exception):
    """Raised when a Docker Compose manifest violates security confinement."""


def _is_within_roots(
    resolved_path: str,
    roots: tuple[str, ...],
    *,
    allow_exact_root: bool = False,
) -> bool:
    for root in roots:
        real_root = os.path.realpath(root)
        if resolved_path == real_root:
            if allow_exact_root:
                return True
            continue
        if resolved_path.startswith(real_root.rstrip("/") + "/"):
            return True
    return False


def _resolve_confined_path(
    raw_path: str,
    base_dir: str,
    managed_roots: tuple[str, ...],
    label: str,
    *,
    allow_exact_root: bool = False,
    allow_logxal_tmp: bool = False,
) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ComposeValidationError(f"Empty or invalid path in {label}")
    cleaned = raw_path.strip()
    if "\x00" in cleaned:
        raise ComposeValidationError(f"Null byte forbidden in {label}")
    if "$" in cleaned:
        raise ComposeValidationError(
            f"Variable interpolation is forbidden in security-sensitive path ({label}): {cleaned}"
        )
    if cleaned.startswith("~"):
        raise ComposeValidationError(f"Home directory expansion forbidden in {label}: {cleaned}")
    if "docker.sock" in cleaned.lower():
        raise ComposeValidationError(f"Docker socket reference forbidden in {label}: {cleaned}")

    candidate = cleaned if os.path.isabs(cleaned) else os.path.join(base_dir, cleaned)
    # Reject symlink components inside managed roots before realpath to prevent TOCTOU swaps.
    abs_norm = os.path.normpath(candidate)
    for root in managed_roots:
        real_root = os.path.realpath(root)
        root_prefix = real_root.rstrip("/") + "/"
        if abs_norm.startswith(root_prefix):
            rel = abs_norm[len(root_prefix):]
            cur = real_root
            for seg in rel.split("/"):
                if not seg or seg == ".":
                    continue
                cur = os.path.join(cur, seg)
                if os.path.lexists(cur) and os.path.islink(cur):
                    raise ComposeValidationError(f"Symlink component escapes managed roots in {label}: {cur}")
    resolved = os.path.realpath(candidate)

    if "docker.sock" in resolved.lower():
        raise ComposeValidationError(f"Docker socket reference forbidden in {label}: {resolved}")

    if _is_within_roots(resolved, managed_roots, allow_exact_root=allow_exact_root):
        return resolved

    if allow_logxal_tmp:
        for tmp_root in ENV_FILE_TMP_ROOTS:
            real_tmp = os.path.realpath(tmp_root)
            prefix = real_tmp.rstrip("/") + "/"
            if resolved.startswith(prefix):
                rel = resolved[len(prefix):]
                first_seg = rel.split("/", 1)[0]
                if first_seg.startswith("logxal_"):
                    return resolved

    raise ComposeValidationError(
        f"Path escapes managed deployment roots ({label}): {cleaned} -> {resolved}"
    )


def _is_truthy_bool(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return val != 0
    if isinstance(val, str):
        low = val.strip().lower()
        if "$" in low:
            return True
        return low not in ("", "false", "0", "no", "off")
    return bool(val)


def _check_namespace_value(svc_name: str, key: str, val: Any) -> None:
    if val is None:
        return
    if not isinstance(val, str):
        raise ComposeValidationError(
            f"Service '{svc_name}' has invalid non-string '{key}': {val!r}"
        )
    low = val.strip().lower()
    if "$" in low:
        raise ComposeValidationError(
            f"Service '{svc_name}' forbids variable interpolation in '{key}': {val}"
        )
    if low == "host" or low.startswith("container:"):
        raise ComposeValidationError(
            f"Service '{svc_name}' forbids host/container namespace sharing ({key}: {val})"
        )


def _validate_volume_entry(
    svc_name: str,
    entry: Any,
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    if isinstance(entry, str):
        raw = entry.strip()
        if not raw:
            return
        if "$" in raw:
            raise ComposeValidationError(
                f"Service '{svc_name}' forbids variable interpolation in volume entry: {raw}"
            )
        if "docker.sock" in raw.lower():
            raise ComposeValidationError(
                f"Service '{svc_name}' forbids mounting docker.sock: {raw}"
            )
        parts = raw.split(":")
        if len(parts) >= 3:
            opts = [o.strip().lower() for o in parts[2].split(",") if o.strip()]
            for opt in opts:
                if "$" in opt or opt in FORBIDDEN_PROPAGATION:
                    raise ComposeValidationError(
                        f"Service '{svc_name}' forbids mount propagation option '{opt}' in volume: {raw}"
                    )
        if len(parts) >= 2:
            source = parts[0].strip()
            if source.startswith(("/", ".", "~")) or "/" in source:
                _resolve_confined_path(
                    source,
                    base_dir,
                    managed_roots,
                    f"service '{svc_name}' volume mount",
                )
        return

    if isinstance(entry, dict):
        vtype = str(entry.get("type") or "").strip().lower()
        source = str(entry.get("source") or "").strip()
        target = str(entry.get("target") or "").strip()

        if any("$" in str(v) for v in (vtype, source, target, entry.get("read_only") or "")):
            raise ComposeValidationError(
                f"Service '{svc_name}' forbids variable interpolation in volume entry"
            )
        if "docker.sock" in source.lower() or "docker.sock" in target.lower():
            raise ComposeValidationError(
                f"Service '{svc_name}' forbids mounting docker.sock in volume entry"
            )

        bind_cfg = entry.get("bind")
        if isinstance(bind_cfg, dict):
            prop = str(bind_cfg.get("propagation") or "").strip().lower()
            if prop and ("$" in prop or prop in FORBIDDEN_PROPAGATION):
                raise ComposeValidationError(
                    f"Service '{svc_name}' forbids bind propagation '{prop}'"
                )

        looks_like_host_path = bool(source) and (
            source.startswith(("/", ".", "~")) or "/" in source
        )
        if vtype == "bind" or looks_like_host_path or "$" in source:
            if not source:
                raise ComposeValidationError(
                    f"Service '{svc_name}' bind mount missing source path"
                )
            _resolve_confined_path(
                source,
                base_dir,
                managed_roots,
                f"service '{svc_name}' bind mount",
            )
        return

    raise ComposeValidationError(
        f"Service '{svc_name}' has unsupported volume entry type: {type(entry).__name__}"
    )


def _validate_build_config(
    svc_name: str,
    build_cfg: Any,
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    if build_cfg is None:
        return
    if isinstance(build_cfg, str):
        cleaned = build_cfg.strip()
        if not cleaned.lower().startswith(REMOTE_URL_PREFIXES):
            _resolve_confined_path(
                cleaned,
                base_dir,
                managed_roots,
                f"service '{svc_name}' build context",
            )
        return

    if not isinstance(build_cfg, dict):
        raise ComposeValidationError(
            f"Service '{svc_name}' has invalid build section type: {type(build_cfg).__name__}"
        )

    if "privileged" in build_cfg and _is_truthy_bool(build_cfg["privileged"]):
        raise ComposeValidationError(
            f"Service '{svc_name}' forbids build.privileged"
        )

    # LOGXAL-063: Forbid forwarding host SSH agent sockets into container builds
    if "ssh" in build_cfg and build_cfg["ssh"] is not None:
        raise ComposeValidationError(
            f"Service '{svc_name}' forbids build.ssh"
        )

    # AG-06: Forbid BuildKit entitlements, cache_to, secrets, and local cache_from escapes
    for bad_build_key in ("entitlements", "cache_to", "secrets"):
        if build_cfg.get(bad_build_key):
            raise ComposeValidationError(
                f"Service '{svc_name}' forbids build.{bad_build_key}"
            )
    cache_from = build_cfg.get("cache_from")
    if cache_from:
        cf_items = cache_from if isinstance(cache_from, list) else [cache_from]
        for cf_item in cf_items:
            cf_str = str(cf_item).strip()
            cf_low = cf_str.lower()
            if (
                not cf_str
                or "$" in cf_str
                or ".." in cf_str
                or "type=local" in cf_low
                or "src=" in cf_low
                or "source=" in cf_low
                or cf_str.startswith(("/", ".", "~"))
            ):
                raise ComposeValidationError(
                    f"Service '{svc_name}' forbids local/interpolated build.cache_from: {cf_str}"
                )

    if "network" in build_cfg and build_cfg["network"] is not None:
        _check_namespace_value(svc_name, "build.network", build_cfg["network"])

    context_dir = base_dir
    ctx = build_cfg.get("context")
    if isinstance(ctx, str) and ctx.strip():
        cleaned_ctx = ctx.strip()
        if not cleaned_ctx.lower().startswith(REMOTE_URL_PREFIXES):
            context_dir = _resolve_confined_path(
                cleaned_ctx,
                base_dir,
                managed_roots,
                f"service '{svc_name}' build.context",
            )

    dockerfile = build_cfg.get("dockerfile")
    if isinstance(dockerfile, str) and dockerfile.strip():
        _resolve_confined_path(
            dockerfile.strip(),
            context_dir,
            managed_roots,
            f"service '{svc_name}' build.dockerfile",
        )

    add_ctx = build_cfg.get("additional_contexts")
    if isinstance(add_ctx, dict):
        items = list(add_ctx.values())
    elif isinstance(add_ctx, list):
        items = [
            item.split("=", 1)[1] if isinstance(item, str) and "=" in item else item
            for item in add_ctx
        ]
    else:
        items = []

    for val in items:
        if not isinstance(val, str):
            continue
        cleaned = val.strip()
        low = cleaned.lower()
        if not cleaned or low.startswith(REMOTE_URL_PREFIXES) or low.startswith(
            ("docker-image://", "target:", "service:")
        ):
            continue
        _resolve_confined_path(
            cleaned,
            base_dir,
            managed_roots,
            f"service '{svc_name}' build.additional_contexts",
        )


def _validate_env_file(
    svc_name: str,
    env_file: Any,
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    if env_file is None:
        return
    entries = env_file if isinstance(env_file, list) else [env_file]
    for entry in entries:
        if isinstance(entry, str):
            path_val = entry
        elif isinstance(entry, dict) and "path" in entry:
            path_val = entry["path"]
        else:
            raise ComposeValidationError(
                f"Service '{svc_name}' has invalid env_file entry: {entry!r}"
            )
        _resolve_confined_path(
            path_val,
            base_dir,
            managed_roots,
            f"service '{svc_name}' env_file",
            allow_logxal_tmp=True,
        )


def _validate_top_level_volumes(
    volumes_cfg: Any,
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    if not isinstance(volumes_cfg, dict):
        return
    for vol_name, cfg in volumes_cfg.items():
        if not isinstance(cfg, dict):
            continue
        driver = str(cfg.get("driver") or "").strip().lower()
        if driver and driver != "local":
            raise ComposeValidationError(
                f"Top-level volume '{vol_name}' forbids custom volume driver '{driver}'"
            )
        if cfg.get("driver_opts") is not None:
            raise ComposeValidationError(
                f"Top-level volume '{vol_name}' forbids volume driver_opts (host mount escapes managed app directory)"
            )


def _validate_top_level_file_map(
    section_name: str,
    section_cfg: Any,
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    if not isinstance(section_cfg, dict):
        return
    for item_name, cfg in section_cfg.items():
        if not isinstance(cfg, dict):
            continue
        file_ref = cfg.get("file")
        if file_ref is not None:
            _resolve_confined_path(
                str(file_ref),
                base_dir,
                managed_roots,
                f"top-level {section_name}.{item_name}.file",
            )


_FORBIDDEN_CONTROL_NET_MARKERS = ("logxal-proxy-ctrl", "proxy-ctrl", "socket-proxy")


def _validate_networks(
    doc: dict[str, Any],
    services: dict[str, Any] | None,
    *,
    allow_managed_proxy: bool = False,
) -> None:
    """Reject attaching arbitrary stacks to `logxal-proxy-ctrl` or internal socket-proxy networks (AG-06)."""
    if allow_managed_proxy:
        return

    def _check_net_name(raw_name: Any, label: str) -> None:
        if raw_name is None:
            return
        text = str(raw_name).strip()
        if "$" in text:
            raise ComposeValidationError(
                f"Variable interpolation is forbidden in {label}: {text}"
            )
        low = text.lower()
        if any(marker in low for marker in _FORBIDDEN_CONTROL_NET_MARKERS):
            raise ComposeValidationError(
                f"Attaching to restricted proxy control network '{text}' is forbidden ({label})"
            )

    top_nets = doc.get("networks")
    if isinstance(top_nets, dict):
        for net_key, net_cfg in top_nets.items():
            _check_net_name(net_key, f"top-level networks.{net_key}")
            if isinstance(net_cfg, dict) and "name" in net_cfg:
                _check_net_name(net_cfg.get("name"), f"top-level networks.{net_key}.name")

    if isinstance(services, dict):
        for svc_name, svc in services.items():
            if not isinstance(svc, dict):
                continue
            svc_nets = svc.get("networks")
            if isinstance(svc_nets, list):
                for entry in svc_nets:
                    _check_net_name(entry, f"service '{svc_name}' networks")
            elif isinstance(svc_nets, dict):
                for net_key in svc_nets:
                    _check_net_name(net_key, f"service '{svc_name}' networks.{net_key}")


def _validate_managed_proxy_stack(
    doc: dict[str, Any],
    base_dir: str,
    managed_roots: tuple[str, ...],
) -> None:
    """Structural allowlist strictly for `/opt/logxal-proxy/docker-compose.yml` (`AG-03`)."""
    real_base = os.path.realpath(base_dir)
    in_prod_proxy = real_base == os.path.realpath("/opt/logxal-proxy")
    in_test_proxy = (
        os.geteuid() != 0
        and any(
            real_base == os.path.realpath(r)
            or (real_base.startswith(os.path.realpath(r).rstrip("/") + "/") and os.path.basename(real_base) == "logxal-proxy")
            for r in managed_roots
        )
    )
    if not (in_prod_proxy or in_test_proxy):
        raise ComposeValidationError(
            f"--allow-managed-proxy is only permitted for /opt/logxal-proxy (got {real_base})"
        )

    services = doc.get("services")
    if not isinstance(services, dict) or not services:
        raise ComposeValidationError("Managed proxy compose must define 'services'")

    allowed_proxy_svcs = {"logxal-socket-proxy", "logxal-caddy"}
    unknown = set(services.keys()) - allowed_proxy_svcs
    if unknown:
        raise ComposeValidationError(
            f"Managed proxy compose forbids extra services: {sorted(unknown)}"
        )

    sock_svc = services.get("logxal-socket-proxy")
    if sock_svc is not None:
        if not isinstance(sock_svc, dict):
            raise ComposeValidationError("logxal-socket-proxy must be a mapping")
        img = str(sock_svc.get("image") or "").strip()
        if not img.startswith("tecnativa/docker-socket-proxy:"):
            raise ComposeValidationError(f"Unexpected image for logxal-socket-proxy: {img!r}")
        if "privileged" in sock_svc and _is_truthy_bool(sock_svc["privileged"]):
            raise ComposeValidationError("logxal-socket-proxy forbids privileged")
        if sock_svc.get("read_only") is not True:
            raise ComposeValidationError("logxal-socket-proxy requires read_only: true")
        if sock_svc.get("cap_drop") != ["ALL"]:
            raise ComposeValidationError("logxal-socket-proxy requires cap_drop: [ALL]")
        for bad_key in FORBIDDEN_NON_EMPTY_KEYS:
            if sock_svc.get(bad_key):
                raise ComposeValidationError(f"logxal-socket-proxy forbids '{bad_key}'")
        env_map = sock_svc.get("environment") or {}
        if not isinstance(env_map, dict):
            raise ComposeValidationError("logxal-socket-proxy environment must be a mapping")
        for ro_key in ("POST", "EXEC", "SERVICES", "TASKS", "VOLUMES", "AUTH", "SECRETS", "SWARM", "SYSTEM"):
            val = str(env_map.get(ro_key, "")).strip().lower()
            if val not in ("0", "false"):
                raise ComposeValidationError(
                    f"logxal-socket-proxy must set {ro_key}='0' (got {env_map.get(ro_key)!r})"
                )
        vols = sock_svc.get("volumes")
        if vols != ["/var/run/docker.sock:/var/run/docker.sock:ro"]:
            raise ComposeValidationError(
                f"logxal-socket-proxy volumes must strictly equal ['/var/run/docker.sock:/var/run/docker.sock:ro'] (got {vols!r})"
            )
        if "network_mode" in sock_svc and sock_svc["network_mode"] is not None:
            _check_namespace_value("logxal-socket-proxy", "network_mode", sock_svc["network_mode"])
        for ns_key in HOST_NAMESPACE_KEYS:
            if ns_key in sock_svc and sock_svc[ns_key] is not None:
                _check_namespace_value("logxal-socket-proxy", ns_key, sock_svc[ns_key])

    caddy_svc = services.get("logxal-caddy")
    if caddy_svc is not None:
        if not isinstance(caddy_svc, dict):
            raise ComposeValidationError("logxal-caddy must be a mapping")
        img = str(caddy_svc.get("image") or "").strip()
        if not img.startswith("lucaslorentz/caddy-docker-proxy:"):
            raise ComposeValidationError(f"Unexpected image for logxal-caddy: {img!r}")
        if "privileged" in caddy_svc and _is_truthy_bool(caddy_svc["privileged"]):
            raise ComposeValidationError("logxal-caddy forbids privileged")
        if caddy_svc.get("cap_drop") != ["ALL"]:
            raise ComposeValidationError("logxal-caddy requires cap_drop: [ALL]")
        if caddy_svc.get("cap_add") not in (None, [], ["NET_BIND_SERVICE"]):
            raise ComposeValidationError(
                f"logxal-caddy only permits cap_add: ['NET_BIND_SERVICE'] (got {caddy_svc.get('cap_add')!r})"
            )
        for bad_key in FORBIDDEN_NON_EMPTY_KEYS:
            if bad_key == "cap_add":
                continue
            if caddy_svc.get(bad_key):
                raise ComposeValidationError(f"logxal-caddy forbids '{bad_key}'")
        if "network_mode" in caddy_svc and caddy_svc["network_mode"] is not None:
            _check_namespace_value("logxal-caddy", "network_mode", caddy_svc["network_mode"])
        for ns_key in HOST_NAMESPACE_KEYS:
            if ns_key in caddy_svc and caddy_svc[ns_key] is not None:
                _check_namespace_value("logxal-caddy", ns_key, caddy_svc[ns_key])
        for vol_entry in caddy_svc.get("volumes") or []:
            _validate_volume_entry("logxal-caddy", vol_entry, base_dir, managed_roots)


def _validate_snapshot_compose_path(
    compose_path: str,
    snapshot_dir: str,
    *,
    project_dir: str | None,
    managed_roots: tuple[str, ...],
) -> str:
    """Validate that `compose_path` is a genuine isolated TOCTOU snapshot created by op_docker_deploy.sh."""
    if not project_dir:
        raise ComposeValidationError(
            "Snapshot validation requires an explicit confined --project-dir"
        )
    resolved_project = os.path.realpath(project_dir)
    if not _is_within_roots(resolved_project, managed_roots, allow_exact_root=True):
        raise ComposeValidationError(
            f"Project directory outside managed deployment roots: {project_dir} -> {resolved_project}"
        )

    if not snapshot_dir or not isinstance(snapshot_dir, str) or not os.path.isabs(snapshot_dir):
        raise ComposeValidationError(f"Invalid compose snapshot directory: {snapshot_dir!r}")

    try:
        dir_lstat = os.lstat(snapshot_dir)
    except OSError as exc:
        raise ComposeValidationError(f"Snapshot directory unreadable '{snapshot_dir}': {exc}") from exc

    if stat.S_ISLNK(dir_lstat.st_mode) or not stat.S_ISDIR(dir_lstat.st_mode):
        raise ComposeValidationError(f"Snapshot directory must be a non-symlink directory: {snapshot_dir}")
    if stat.S_IMODE(dir_lstat.st_mode) != 0o700:
        raise ComposeValidationError(f"Snapshot directory must have mode 0700: {snapshot_dir}")

    euid = os.geteuid()
    if euid == 0 and dir_lstat.st_uid != 0:
        raise ComposeValidationError(f"Snapshot directory must be root-owned: {snapshot_dir}")
    if dir_lstat.st_uid != euid:
        raise ComposeValidationError(f"Snapshot directory owner mismatch: {snapshot_dir}")

    real_snap_dir = os.path.realpath(snapshot_dir)
    if not os.path.basename(real_snap_dir).startswith("logxal-compose-snap-"):
        raise ComposeValidationError(f"Untrusted snapshot directory name: {snapshot_dir}")

    if euid == 0:
        safe_prefixes = (
            os.path.realpath("/run").rstrip("/") + "/",
            "/run/",
            os.path.realpath("/tmp").rstrip("/") + "/",  # noqa: S108  # nosec B108
            "/tmp/",  # noqa: S108  # nosec B108
            "/private/tmp/",  # noqa: S108  # nosec B108
        )
        if not any(real_snap_dir.startswith(pfx) for pfx in safe_prefixes):
            raise ComposeValidationError(f"Root snapshot directory must reside under /run or /tmp: {real_snap_dir}")

    try:
        file_lstat = os.lstat(compose_path)
    except OSError as exc:
        raise ComposeValidationError(f"Snapshot compose file unreadable '{compose_path}': {exc}") from exc

    if stat.S_ISLNK(file_lstat.st_mode) or not stat.S_ISREG(file_lstat.st_mode):
        raise ComposeValidationError(f"Snapshot compose file must be a regular non-symlink file: {compose_path}")
    if stat.S_IMODE(file_lstat.st_mode) != 0o600:
        raise ComposeValidationError(f"Snapshot compose file must have mode 0600: {compose_path}")
    if euid == 0 and file_lstat.st_uid != 0:
        raise ComposeValidationError(f"Snapshot compose file must be root-owned: {compose_path}")
    if file_lstat.st_uid != euid:
        raise ComposeValidationError(f"Snapshot compose file owner mismatch: {compose_path}")

    resolved_compose = os.path.realpath(compose_path)
    if not resolved_compose.startswith(real_snap_dir.rstrip("/") + "/"):
        raise ComposeValidationError(
            f"Compose snapshot outside declared snapshot dir: {compose_path} -> {resolved_compose}"
        )
    return resolved_compose


def validate_compose_file(
    compose_path: str,
    *,
    project_dir: str | None = None,
    snapshot_dir: str | None = None,
    allow_managed_proxy: bool = False,
    managed_roots: tuple[str, ...] = MANAGED_ROOTS,
    _visited: set[str] | None = None,
) -> str:
    """Validate a Docker Compose YAML file against strict host-confinement rules."""
    if yaml is None:
        raise ComposeValidationError(
            f"PyYAML unavailable for compose validation: {_YAML_IMPORT_ERR}"
        )

    if not compose_path or not isinstance(compose_path, str):
        raise ComposeValidationError("Compose file path is empty")

    if snapshot_dir is not None and _visited is None:
        resolved_compose = _validate_snapshot_compose_path(
            compose_path,
            snapshot_dir,
            project_dir=project_dir,
            managed_roots=managed_roots,
        )
    else:
        resolved_compose = os.path.realpath(compose_path)
        if not _is_within_roots(resolved_compose, managed_roots, allow_exact_root=False):
            raise ComposeValidationError(
                f"Compose file outside managed deployment roots: {compose_path} -> {resolved_compose}"
            )
        if not os.path.isfile(resolved_compose):
            raise ComposeValidationError(f"Compose file does not exist: {compose_path}")

    visited = _visited if _visited is not None else set()
    if resolved_compose in visited:
        return resolved_compose
    visited.add(resolved_compose)

    if project_dir is not None:
        resolved_project = os.path.realpath(project_dir)
        if not _is_within_roots(resolved_project, managed_roots, allow_exact_root=True):
            raise ComposeValidationError(
                f"Project directory outside managed deployment roots: {project_dir} -> {resolved_project}"
            )
        base_dir = resolved_project
    else:
        base_dir = os.path.dirname(resolved_compose)

    try:
        with open(resolved_compose, "r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
    except Exception as exc:
        raise ComposeValidationError(
            f"Failed to parse compose YAML '{compose_path}': {exc}"
        ) from exc

    if not isinstance(doc, dict):
        raise ComposeValidationError(
            f"Compose file '{compose_path}' must contain a YAML mapping"
        )

    # AG-06: Unconditionally forbid top-level `include` (closes un-snapshotted TOCTOU races)
    if "include" in doc and doc["include"] is not None:
        raise ComposeValidationError(
            "Compose top-level 'include' directive is forbidden (un-snapshotted file escapes managed TOCTOU confinement)"
        )

    _validate_top_level_volumes(doc.get("volumes"), base_dir, managed_roots)
    _validate_top_level_file_map("secrets", doc.get("secrets"), base_dir, managed_roots)
    _validate_top_level_file_map("configs", doc.get("configs"), base_dir, managed_roots)

    services = doc.get("services")
    if services is not None and not isinstance(services, dict):
        raise ComposeValidationError("Compose 'services' section must be a mapping")

    _validate_networks(doc, services, allow_managed_proxy=allow_managed_proxy)

    if allow_managed_proxy:
        _validate_managed_proxy_stack(doc, base_dir, managed_roots)
        return resolved_compose

    if services is not None:
        for svc_name, svc in services.items():
            if svc is None:
                continue
            if not isinstance(svc, dict):
                raise ComposeValidationError(
                    f"Service '{svc_name}' definition must be a mapping"
                )

            if "extends" in svc and svc["extends"] is not None:
                raise ComposeValidationError(
                    f"Service '{svc_name}' forbids 'extends' directive (un-snapshotted file escapes managed TOCTOU confinement)"
                )

            if "privileged" in svc and _is_truthy_bool(svc["privileged"]):
                raise ComposeValidationError(
                    f"Service '{svc_name}' forbids privileged: true"
                )

            if "network_mode" in svc and svc["network_mode"] is not None:
                _check_namespace_value(svc_name, "network_mode", svc["network_mode"])

            for ns_key in HOST_NAMESPACE_KEYS:
                if ns_key in svc and svc[ns_key] is not None:
                    _check_namespace_value(svc_name, ns_key, svc[ns_key])

            for bad_key in FORBIDDEN_NON_EMPTY_KEYS:
                if bad_key in svc and svc[bad_key]:
                    raise ComposeValidationError(
                        f"Service '{svc_name}' forbids '{bad_key}'"
                    )

            if "build" in svc:
                _validate_build_config(svc_name, svc["build"], base_dir, managed_roots)

            if "volumes" in svc and svc["volumes"] is not None:
                vols = svc["volumes"]
                if not isinstance(vols, list):
                    raise ComposeValidationError(
                        f"Service '{svc_name}' volumes must be a list"
                    )
                for vol_entry in vols:
                    _validate_volume_entry(svc_name, vol_entry, base_dir, managed_roots)

            if "env_file" in svc:
                _validate_env_file(svc_name, svc["env_file"], base_dir, managed_roots)

            labels = svc.get("labels")
            if labels is not None:
                label_pairs: list[tuple[str, str]] = []
                if isinstance(labels, dict):
                    label_pairs = [(str(k), str(v)) for k, v in labels.items()]
                elif isinstance(labels, list):
                    for item in labels:
                        if isinstance(item, str) and "=" in item:
                            lk, lv = item.split("=", 1)
                            label_pairs.append((lk.strip(), lv))
                is_logxal_override = os.path.basename(resolved_compose) == "docker-compose.logxal.override.yml"
                for lk, lv in label_pairs:
                    lk_low = lk.strip().lower()
                    if lk_low == "caddy" or lk_low.startswith("caddy.") or lk_low.startswith("caddy_"):
                        if not is_logxal_override:
                            raise ComposeValidationError(
                                f"Service '{svc_name}' forbids Caddy proxy label '{lk}' outside managed override file"
                            )
                        lv_low = lv.lower()
                        for bad_dir in ("import ", "file_server", "exec ", "templates", "169.254.169.254", "${"):
                            if bad_dir in lv_low:
                                raise ComposeValidationError(
                                    f"Service '{svc_name}' Caddy label '{lk}' contains forbidden directive '{bad_dir.strip()}'"
                                )

    return resolved_compose


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Docker Compose YAML files for logxal sudoers-ops."
    )
    parser.add_argument(
        "--project-dir",
        default=None,
        help="Optional Docker Compose project directory.",
    )
    parser.add_argument(
        "--snapshot-dir",
        default=None,
        help="Optional isolated TOCTOU snapshot directory containing root-owned compose copies.",
    )
    parser.add_argument(
        "--allow-managed-proxy",
        action="store_true",
        default=False,
        help="Permit structural allowlist strictly for /opt/logxal-proxy/docker-compose.yml.",
    )
    parser.add_argument(
        "compose_files",
        nargs="+",
        help="One or more compose YAML file paths to validate.",
    )
    args = parser.parse_args(argv)
    effective_roots = MANAGED_ROOTS
    if os.geteuid() != 0 and os.environ.get("LOGXAL_TEST_MANAGED_ROOT"):
        effective_roots = (os.environ["LOGXAL_TEST_MANAGED_ROOT"],)
    try:
        for cf in args.compose_files:
            validate_compose_file(
                cf,
                project_dir=args.project_dir,
                snapshot_dir=args.snapshot_dir,
                allow_managed_proxy=args.allow_managed_proxy,
                managed_roots=effective_roots,
            )
    except ComposeValidationError as exc:
        print(f"Error: Compose policy violation: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Error: Compose validation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
