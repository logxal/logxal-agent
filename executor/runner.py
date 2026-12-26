"""
logxal Agent — Safe Command Executor

Executes whitelisted commands using subprocess with strict security:
- NEVER uses shell=True
- Always uses shlex.split() for argument parsing
- 30-second hard timeout
- Empty environment (env={})
- Runs as the logxal user
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import time
import uuid
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from utils.logger import get_logger
from utils.redactor import scrub_secrets
from executor.safe_log_reader import read_safe_log_tail

logger = get_logger("executor.runner")

_MAX_SYNC_STREAM_BYTES = 64 * 1024  # Cap synchronous stdout/stderr buffering under 64M cgroup


def _read_bounded_stream(stream, cap_bytes: int = _MAX_SYNC_STREAM_BYTES) -> bytes:
    """Read and drain a stream completely while keeping at most `cap_bytes` in RAM."""
    buf = bytearray()
    try:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            if isinstance(chunk, str):
                chunk = chunk.encode("utf-8", errors="replace")
            remaining = cap_bytes - len(buf)
            if remaining > 0:
                buf.extend(chunk[:remaining])
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass
    return bytes(buf)


def _kill_process_tree(proc: subprocess.Popen) -> None:
    """Best-effort termination of a spawned process and its POSIX process group."""
    try:
        if os.name == "posix" and getattr(proc, "pid", None):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _run_bounded_subprocess(
    args: list[str],
    *,
    timeout: float,
    env: dict[str, str],
    max_stream_bytes: int = _MAX_SYNC_STREAM_BYTES,
    on_timeout: Optional[Callable[[], None]] = None,
) -> tuple[int, str, str]:
    """Run a subprocess via Popen with bounded 64 KiB stream readers."""
    import threading

    spawn_kwargs = {"start_new_session": True} if os.name == "posix" else {}
    proc = subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        shell=False,
        **spawn_kwargs,
    )
    out_box: list[bytes] = [b""]
    err_box: list[bytes] = [b""]

    def _collect(stream, target: list[bytes]) -> None:
        if stream is None:
            return
        target[0] = _read_bounded_stream(stream, cap_bytes=max_stream_bytes)

    t_out = threading.Thread(target=_collect, args=(proc.stdout, out_box), daemon=True)
    t_err = threading.Thread(target=_collect, args=(proc.stderr, err_box), daemon=True)
    t_out.start()
    t_err.start()

    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        if on_timeout is not None:
            try:
                on_timeout()
            except Exception:
                pass
        _kill_process_tree(proc)
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
        raise

    t_out.join(timeout=2.0)
    t_err.join(timeout=2.0)
    final_rc = rc if rc is not None else (proc.returncode if proc.returncode is not None else 0)
    return (
        final_rc,
        out_box[0].decode("utf-8", errors="replace"),
        err_box[0].decode("utf-8", errors="replace"),
    )

_LOG_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bDB_URI=[^\s]+"), "DB_URI=[REDACTED_SECRET]"),
    (re.compile(r"(?i)(https?://)[^\s:@\"']+?:[^\s:@\"']+?@"), r"\1[REDACTED_SECRET]@"),
    (
        re.compile(
            r"(?i)(--(?:encrypt-key|decrypt-key|upload-url|download-url|db-uri)(?:=|\s+))(?:'[^']*'|\"[^\"]*\"|\S+)"
        ),
        r"\1[REDACTED_SECRET]",
    ),
    (
        re.compile(
            r"""(?i)("(?:env_file_content|write_file_content|content|git_token|encrypt_key|decrypt_key|db_uri)"\s*:\s*)"(?:\\.|[^"\\])*\""""
        ),
        r'\1"[REDACTED_SECRET]"',
    ),
)


def _redact_command_for_log(text: str) -> str:
    """Mask inline secrets, keys, credentials, and presigned URLs before writing logs."""
    if not text:
        return text
    cleaned = text
    for pat, repl in _LOG_REDACT_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _shred_temp_paths(paths: list[str]) -> None:
    """Zero-fill and unlink ephemeral agent secret helper files."""
    for p in paths:
        if not p:
            continue
        try:
            if os.path.isfile(p):
                size = os.path.getsize(p)
                if size > 0:
                    with open(p, "r+b") as fh:
                        fh.write(b"\x00" * size)
                        fh.flush()
                        os.fsync(fh.fileno())
        except Exception:
            pass
        try:
            os.unlink(p)
        except FileNotFoundError:
            pass
        except Exception:
            pass


_DOCKER_BINS = frozenset({"docker", "/usr/bin/docker", "/bin/docker", "/usr/local/bin/docker"})
_PYTHON_BINS = frozenset({
    "python3", "python",
    "/usr/bin/python3", "/usr/bin/python",
    "/usr/local/bin/python3", "/usr/local/bin/python",
    "/opt/logxal/logxal-agent/venv/bin/python3",
    "/opt/logxal/logxal-agent/venv/bin/python",
})
_GIT_BINS = frozenset({"git", "/usr/bin/git", "/bin/git", "/usr/local/bin/git"})
_RAILPACK_BINS = frozenset({"railpack", "/usr/local/bin/railpack", "/usr/bin/railpack"})
_SYSTEMCTL_BINS = frozenset({"systemctl", "/bin/systemctl", "/usr/bin/systemctl"})
_JOURNALCTL_BINS = frozenset({"journalctl", "/bin/journalctl", "/usr/bin/journalctl"})
_TAIL_BINS = frozenset({"tail", "/usr/bin/tail", "/bin/tail"})
_NGINX_BINS = frozenset({"nginx", "/usr/sbin/nginx", "/usr/bin/nginx"})
_APACHE_BINS = frozenset({
    "apachectl", "/usr/sbin/apachectl", "/usr/bin/apachectl",
    "apache2ctl", "/usr/sbin/apache2ctl", "/usr/bin/apache2ctl",
    "httpd", "/usr/sbin/httpd", "/usr/bin/httpd",
})
_CADDY_BINS = frozenset({"caddy", "/usr/bin/caddy", "/usr/local/bin/caddy"})
_UFW_BINS = frozenset({"ufw", "/usr/sbin/ufw", "/usr/bin/ufw"})
_CANONICAL_SUDOERS_OPS_DIR = "/opt/logxal/logxal-agent/sudoers-ops"
_LOCAL_SUDOERS_OPS_DIR = os.path.realpath(
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sudoers-ops")
)


def _is_python_bin(token: str) -> bool:
    import sys as _sys
    return token in _PYTHON_BINS or (bool(_sys.executable) and token == _sys.executable)


def _extract_anchored_sudoers_wrapper_name(raw_path: str) -> str:
    if not raw_path or "\x00" in raw_path or "/" not in raw_path:
        return ""
    if ".." in raw_path.split("/"):
        return ""
    parent, name = os.path.split(raw_path)
    if not name.startswith("op_") or not name.endswith(".sh"):
        return ""
    if parent == _CANONICAL_SUDOERS_OPS_DIR:
        return name
    local_candidate = os.path.join(_LOCAL_SUDOERS_OPS_DIR, name)
    if (
        parent == _LOCAL_SUDOERS_OPS_DIR
        and os.path.isfile(local_candidate)
        and not os.path.islink(local_candidate)
        and os.path.realpath(raw_path) == os.path.realpath(local_candidate)
    ):
        return name
    return ""


def _secret_tmp_dir() -> str:
    candidate = "/var/lib/logxal/tmp"
    if os.path.isdir(candidate) and os.access(candidate, os.W_OK | os.X_OK):
        return candidate
    return "/tmp"  # nosec B108  # noqa: S108


def _prepare_command_secret_context(
    args: list[str],
    effective_args: list[str],
    effective_env: dict[str, str],
    secret_ctx: Optional[dict],
) -> tuple[list[str], list[str], dict[str, str], list[str]]:
    """Materialize fetched one-time secrets safely into 0600 temp files for execution.

    Returns `(updated_args, updated_effective_args, updated_env, temp_paths_to_shred)`.
    """
    if not secret_ctx:
        return args, effective_args, effective_env, []

    tmp_paths: list[str] = []
    out_args = list(args)
    out_eff = list(effective_args)
    out_env = dict(effective_env)
    tmp_dir = _secret_tmp_dir()

    # Backup / restore executor modules receive secrets via --secrets-file JSON
    if (
        len(out_args) >= 3
        and _is_python_bin(out_args[0])
        and out_args[1] == "-m"
        and out_args[2] in ("executor.backup", "executor.restore")
    ):
        sec_path = os.path.join(tmp_dir, f"logxal_sec_{uuid.uuid4().hex}.json")
        old_umask = os.umask(0o077)
        try:
            with open(sec_path, "w", encoding="utf-8") as fh:
                json.dump(secret_ctx, fh)
            os.chmod(sec_path, 0o600)
        finally:
            os.umask(old_umask)
        tmp_paths.append(sec_path)
        extra_flags = ["--secrets-file", sec_path]
        out_args.extend(extra_flags)
        out_eff.extend(extra_flags)

    # Git clone/pull receives token via 0700 GIT_ASKPASS + 0600 token file (never argv or .git/config)
    git_token = secret_ctx.get("git_token")
    if git_token and out_args and out_args[0] in _GIT_BINS:
        from urllib.parse import urlparse as _git_urlparse

        git_url_valid = True
        for arg_tok in out_args[1:]:
            if "://" in arg_tok or arg_tok.startswith(("http:", "https:", "ssh:", "git:")):
                parsed = _git_urlparse(arg_tok.strip())
                host_clean = (parsed.hostname or "").lower().rstrip(".")
                if (
                    parsed.scheme.lower() != "https"
                    or host_clean != "github.com"
                    or parsed.port not in (None, 443)
                    or parsed.username is not None
                    or parsed.password is not None
                ):
                    git_url_valid = False
                    break

        if not git_url_valid:
            logger.warning("refusing_git_askpass_for_non_github_url")
        else:
            # Defense-in-depth: disable HTTP redirects so a spoofed/redirected origin cannot harvest GIT_ASKPASS
            if len(out_args) >= 2 and not (
                out_args[1] == "-c" and len(out_args) >= 3 and "http.followRedirects=false" in out_args[2]
            ):
                out_args = [out_args[0], "-c", "http.followRedirects=false", *out_args[1:]]
            if len(out_eff) >= 2 and out_eff[0] in _GIT_BINS and not (
                out_eff[1] == "-c" and len(out_eff) >= 3 and "http.followRedirects=false" in out_eff[2]
            ):
                out_eff = [out_eff[0], "-c", "http.followRedirects=false", *out_eff[1:]]

            tok_path = os.path.join(tmp_dir, f"logxal_gt_{uuid.uuid4().hex}")
            ak_path = os.path.join(tmp_dir, f"logxal_ak_{uuid.uuid4().hex}.sh")
            old_umask = os.umask(0o077)
            try:
                with open(tok_path, "w", encoding="utf-8") as fh:
                    fh.write(str(git_token))
                os.chmod(tok_path, 0o600)
                script = (
                    "#!/bin/sh\n"
                    'case "$1" in\n'
                    '  "Username for \'https://github.com\'"*|"Username for \'https://github.com/"*|\\\n'
                    '  "Password for \'https://github.com\'"*|"Password for \'https://github.com/"*|\\\n'
                    '  "Username for \'https://x-access-token@github.com\'"*|"Username for \'https://x-access-token@github.com/"*|\\\n'
                    '  "Password for \'https://x-access-token@github.com\'"*|"Password for \'https://x-access-token@github.com/"*|\\\n'
                    "  https://github.com|https://github.com/*|https://x-access-token@github.com|https://x-access-token@github.com/*) ;;\n"
                    "  *) exit 1 ;;\n"
                    "esac\n"
                    'case "$1" in\n'
                    '  *Username*|*username*) printf "%s\\n" "x-access-token" ;;\n'
                    f'  *Password*|*password*) cat {shlex.quote(tok_path)} ; printf "\\n" ;;\n'
                    "esac\n"
                )
                with open(ak_path, "w", encoding="utf-8") as fh:
                    fh.write(script)
                os.chmod(ak_path, 0o700)
            finally:
                os.umask(old_umask)
            tmp_paths.extend([tok_path, ak_path])
            out_env["GIT_ASKPASS"] = ak_path
            out_env["GIT_TERMINAL_PROMPT"] = "0"
            for idx, item in enumerate(out_eff):
                if item.endswith("/op_scoped_exec.sh") or item == "op_scoped_exec.sh":
                    out_eff = out_eff[: idx + 1] + [f"--askpass={ak_path}"] + out_eff[idx + 1 :]
                    break

    return out_args, out_eff, out_env, tmp_paths

# Default hard timeout for command execution (seconds)
DEFAULT_COMMAND_TIMEOUT = 600
MAX_COMMAND_TIMEOUT = 1860

# Minimal safe environment for subprocess execution.
# Only PATH is set — no inherited vars, secrets, or user config.
# This ensures commands like systemctl, ps, df, free are discoverable.
SAFE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "C.UTF-8",
    "HOME": "/var/lib/logxal",
    "USER": "logxal",
    "LOGNAME": "logxal",
    "DOCKER_CONFIG": "/var/lib/logxal/.docker",
    "TMPDIR": "/var/lib/logxal/tmp",
}

_SYSTEMD_RUN_PATH: str | None = None
_CAN_USE_SYSTEMD_RUN: bool | None = None
_SCOPED_UNIT_RE = re.compile(r"^logxal-job-[a-f0-9-]+\.(?:scope|service)$")


class IsolationUnavailableError(RuntimeError):
    """Raised when a heavy workload cannot be isolated outside the 64M daemon cgroup."""


def is_heavy_workload(args: list[str]) -> bool:
    """Classify whether a raw (pre-wrapper) command requires cgroup escape outside 64M daemon."""
    if not args:
        return False
    idx = 0
    while idx < len(args) and args[idx] in ("sudo", "-n"):
        idx += 1
    sub = args[idx:]
    if not sub:
        return False
    head = sub[0]
    wrapper_name = _extract_anchored_sudoers_wrapper_name(head)
    if (
        head in _DOCKER_BINS
        or head in _GIT_BINS
        or head in _RAILPACK_BINS
        or wrapper_name in ("op_docker_deploy.sh", "op_backup_ops.sh")
    ):
        return True
    if _is_python_bin(head) and len(sub) >= 3 and sub[1] == "-m" and sub[2] in (
        "executor.backup",
        "executor.restore",
    ):
        return True
    return False


def _is_sudoers_wrapper_invocation(args: list[str]) -> bool:
    if not args:
        return False
    idx = 0
    while idx < len(args) and args[idx] in ("sudo", "-n"):
        idx += 1
    if idx >= len(args):
        return False
    return bool(_extract_anchored_sudoers_wrapper_name(args[idx]))


def _resolve_sudoers_wrapper_dir() -> str:
    """Resolve the sudoers-ops wrapper directory (installed path with repo fallback)."""
    wrapper_dir = "/opt/logxal/logxal-agent/sudoers-ops"
    if not os.path.isdir(wrapper_dir):
        candidate = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sudoers-ops")
        if os.path.isdir(candidate):
            wrapper_dir = candidate
    return wrapper_dir


def _resolve_scoped_exec_wrapper() -> str:
    installed = "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh"
    if os.path.isfile(installed):
        return installed
    local = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "sudoers-ops",
        "op_scoped_exec.sh",
    )
    return local if os.path.isfile(local) else installed


def _resolve_docker_deploy_wrapper() -> str:
    installed = "/opt/logxal/logxal-agent/sudoers-ops/op_docker_deploy.sh"
    if os.path.isfile(installed):
        return installed
    local = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "sudoers-ops",
        "op_docker_deploy.sh",
    )
    return local if os.path.isfile(local) else installed


def extract_scoped_unit_name(args: list[str]) -> str | None:
    """Extract a validated `logxal-job-<id>.scope|service` unit name from an isolated argv."""
    for token in args:
        if token.startswith("--unit="):
            candidate = token.split("=", 1)[1].strip()
            if _SCOPED_UNIT_RE.match(candidate):
                return candidate
    return None


def _attach_harden_unit(args: list[str]) -> list[str]:
    """Attach a unique `--unit=logxal-job-<hex>.service` to harden.sh on systemd hosts.

    Allows runner timeout/cancellation to terminate the root transient systemd unit via
    `op_scoped_exec.sh --stop-unit`, preventing orphaned root hardening processes.
    """
    if os.name != "posix" or not os.path.exists("/run/systemd/system"):
        return args
    if not os.path.isfile(_resolve_scoped_exec_wrapper()):
        return args
    if extract_scoped_unit_name(args) is not None:
        return args
    idx = 0
    while idx < len(args) and args[idx] in ("sudo", "-n"):
        idx += 1
    if idx < len(args) and args[idx] in ("/bin/bash", "/bin/sh"):
        idx += 1
    if idx < len(args) and (
        args[idx] == "/opt/logxal/logxal-agent/harden.sh"
        or args[idx].endswith("/harden.sh")
    ):
        unit = f"logxal-job-{uuid.uuid4().hex[:12]}.service"
        return [*args[: idx + 1], f"--unit={unit}", *args[idx + 1 :]]
    return args


def stop_scoped_unit_sync(unit_name: str | None) -> bool:
    """Request root-owned `op_scoped_exec.sh --stop-unit` termination for an isolated transient unit."""
    if not unit_name or not _SCOPED_UNIT_RE.match(unit_name):
        return False
    wrapper = _resolve_scoped_exec_wrapper()
    if not os.path.isfile(wrapper):
        return False
    try:
        res = subprocess.run(
            ["sudo", "-n", wrapper, "--stop-unit", unit_name],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=8,
            shell=False,
        )
        return res.returncode == 0
    except Exception as exc:
        logger.warning("stop_scoped_unit_failed", unit=unit_name, error=str(exc))
        return False


async def stop_scoped_unit_async(unit_name: str | None) -> bool:
    """Asynchronously invoke `op_scoped_exec.sh --stop-unit` for a timed-out/cancelled isolated job."""
    if not unit_name or not _SCOPED_UNIT_RE.match(unit_name):
        return False
    wrapper = _resolve_scoped_exec_wrapper()
    if not os.path.isfile(wrapper):
        return False
    try:
        stopper = await asyncio.create_subprocess_exec(
            "sudo",
            "-n",
            wrapper,
            "--stop-unit",
            unit_name,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(stopper.wait(), timeout=8.0)
        return stopper.returncode == 0
    except Exception as exc:
        logger.warning("stop_scoped_unit_async_failed", unit=unit_name, error=str(exc))
        return False


def can_use_systemd_run() -> bool:
    """
    Check if systemd-run is available to isolate transient commands into their own cgroup scope.
    Cached after initial probe.
    """
    global _CAN_USE_SYSTEMD_RUN, _SYSTEMD_RUN_PATH
    if _CAN_USE_SYSTEMD_RUN is not None:
        return _CAN_USE_SYSTEMD_RUN

    if os.name != "posix" or not os.path.exists("/run/systemd/system"):
        _CAN_USE_SYSTEMD_RUN = False
        return False

    for candidate in ["/usr/bin/systemd-run", "/bin/systemd-run"]:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            _SYSTEMD_RUN_PATH = candidate
            break

    if not _SYSTEMD_RUN_PATH:
        _SYSTEMD_RUN_PATH = shutil.which("systemd-run")

    if not _SYSTEMD_RUN_PATH:
        _CAN_USE_SYSTEMD_RUN = False
        return False

    # Avoid probing unpermitted sudo systemd-run when non-root (pollutes auth.log).
    if os.geteuid() != 0:
        _CAN_USE_SYSTEMD_RUN = False
        return False

    try:
        probe_cmd = [_SYSTEMD_RUN_PATH, "--scope", "--quiet", "--", "true"]
        probe = subprocess.run(probe_cmd, capture_output=True, timeout=3, shell=False)
        if probe.returncode == 0:
            _CAN_USE_SYSTEMD_RUN = True
            return True
    except Exception:
        pass

    _CAN_USE_SYSTEMD_RUN = False
    return False


def build_isolated_command(
    args: list[str],
    env: dict,
    *,
    is_heavy: bool | None = None,
    require_isolation: bool = False,
    unit_name: str | None = None,
) -> tuple[list[str], dict]:
    """
    Wraps execution inside a transient systemd scope (`logxal-job-<uuid>.scope`)
    or `op_scoped_exec.sh` for heavy commands (docker, git, railpack, backup/restore)
    so they never execute inside `logxal-agent.service`'s tight 64M daemon cgroup.
    """
    heavy = is_heavy_workload(args) if is_heavy is None else bool(is_heavy)
    # Root sudoers wrappers (e.g. op_docker_restart.sh, op_docker_deploy.sh) already handle
    # their own privilege/execution boundary and are not targets of op_scoped_exec.sh.
    if _is_sudoers_wrapper_invocation(args):
        return args, env

    if not can_use_systemd_run():
        head_cmd = args[0] if args else ""
        if head_cmd in _DOCKER_BINS and os.name == "posix" and os.path.exists("/run/systemd/system"):
            deploy_wrapper = _resolve_docker_deploy_wrapper()
            if os.path.isfile(deploy_wrapper):
                cmd_prefix = ["sudo", "-n", deploy_wrapper]
                if unit_name and _SCOPED_UNIT_RE.match(unit_name):
                    eff_unit = f"{unit_name[:-6]}.service" if unit_name.endswith(".scope") else unit_name
                    cmd_prefix.append(f"--unit={eff_unit}")
                return [*cmd_prefix, *args[1:]], env
            if require_isolation and heavy and os.geteuid() != 0:
                raise IsolationUnavailableError(
                    "Heavy workload isolation unavailable: op_docker_deploy.sh missing on systemd host (refusing 64M daemon fallback)"
                )
            return args, env

        scoped_wrapper = "/opt/logxal/logxal-agent/sudoers-ops/op_scoped_exec.sh"
        is_scoped_target = bool(
            args
            and (
                head_cmd in _GIT_BINS
                or head_cmd in _RAILPACK_BINS
                or (
                    _is_python_bin(head_cmd)
                    and len(args) >= 3
                    and args[1] == "-m"
                    and args[2] in ("executor.backup", "executor.restore")
                )
            )
        )
        if is_scoped_target and os.name == "posix" and os.path.exists("/run/systemd/system"):
            if os.path.isfile(scoped_wrapper):
                resolved_args = list(args)
                if _is_python_bin(resolved_args[0]):
                    import sys as _sys
                    resolved_args[0] = _sys.executable
                cmd_prefix = ["sudo", "-n", scoped_wrapper]
                if unit_name and _SCOPED_UNIT_RE.match(unit_name):
                    cmd_prefix.append(f"--unit={unit_name}")
                if "GIT_ASKPASS" in env and head_cmd in _GIT_BINS:
                    cmd_prefix.append(f"--askpass={env['GIT_ASKPASS']}")
                return [*cmd_prefix, *resolved_args], env
            if require_isolation and heavy and os.geteuid() != 0:
                raise IsolationUnavailableError(
                    "Heavy workload isolation unavailable: op_scoped_exec.sh missing on systemd host (refusing 64M daemon fallback)"
                )
        return args, env

    scope_name = (
        unit_name
        if (unit_name and _SCOPED_UNIT_RE.match(unit_name))
        else f"logxal-job-{uuid.uuid4().hex[:12]}.scope"
    )
    prefix: list[str] = []

    # Check if sudo is needed
    if os.geteuid() != 0:
        prefix.extend(["sudo", "-n"])

    mem_max_mb = 384
    mem_high_mb = 256
    if heavy:
        mem_total_mb = 1024
        try:
            with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as _mi:
                for _line in _mi:
                    if _line.startswith("MemTotal:"):
                        mem_total_mb = max(256, int(_line.split()[1]) // 1024)
                        break
        except Exception:
            pass
        mem_max_mb = max(512, min(2048, int(mem_total_mb * 0.60)))
        mem_high_mb = max(384, int(mem_max_mb * 0.75))

    prefix.extend([
        _SYSTEMD_RUN_PATH or "systemd-run",
        "--scope",
        f"--unit={scope_name}",
        f"--property=MemoryMax={mem_max_mb}M",
        f"--property=MemoryHigh={mem_high_mb}M",
        "--property=CPUQuota=80%",
        "--quiet",
    ])

    for k, v in env.items():
        prefix.append(f"--setenv={k}={v}")

    prefix.append("--")
    return prefix + args, env


def map_to_sudoers_wrapper(args: list[str]) -> list[str]:
    """
    Translates legacy privileged systemd-run and wildcard commands into
    hardened sudoers-ops/ wrapper invocations.
    """
    if not args:
        return args

    # Check if already a wrapper invocation (must be args[0] or args[1] after sudo, never an arbitrary positional arg)
    first_bin = args[1] if (len(args) >= 2 and args[0] == "sudo") else args[0]
    if _extract_anchored_sudoers_wrapper_name(first_bin):
        return args

    wrapper_dir = _resolve_sudoers_wrapper_dir()

    idx = 0
    has_sudo = False
    if args[0] == "sudo":
        has_sudo = True
        idx = 1

    if idx >= len(args):
        return args

    # Match systemd-run commands
    if args[idx] in ("/usr/bin/systemd-run", "/bin/systemd-run", "systemd-run"):
        # Consume flags (--wait, --collect, --property=...)
        p_idx = idx + 1
        while p_idx < len(args) and args[p_idx].startswith("-"):
            p_idx += 1

        if p_idx >= len(args):
            return args

        payload = args[p_idx:]
        sub_bin = payload[0]

        prefix = ["sudo"] if has_sudo else []

        if sub_bin in ("/bin/cp", "cp"):
            return prefix + [os.path.join(wrapper_dir, "op_cp.sh")] + payload[1:]
        if sub_bin in ("/bin/mv", "mv"):
            return prefix + [os.path.join(wrapper_dir, "op_mv.sh")] + payload[1:]
        if sub_bin in ("/bin/ln", "ln"):
            return prefix + [os.path.join(wrapper_dir, "op_ln.sh")] + payload[1:]
        if sub_bin in ("/bin/rm", "rm"):
            return prefix + [os.path.join(wrapper_dir, "op_rm.sh")] + payload[1:]
        if sub_bin in ("/bin/chmod", "chmod"):
            return prefix + [os.path.join(wrapper_dir, "op_chmod.sh")] + payload[1:]
        if sub_bin in ("/bin/ls", "ls"):
            return prefix + [os.path.join(wrapper_dir, "op_ls.sh")] + payload[1:]
        if sub_bin in ("/usr/sbin/nginx", "/usr/bin/nginx", "nginx") and payload[1:] == ["-t"]:
            return prefix + [os.path.join(wrapper_dir, "op_nginx_test.sh")]
        if sub_bin in _APACHE_BINS and payload[1:] in (["-t"], ["configtest"]):
            return prefix + [os.path.join(wrapper_dir, "op_apache_test.sh")]
        if sub_bin in ("/bin/systemctl", "/usr/bin/systemctl", "systemctl"):
            if len(payload) == 3 and payload[1] == "reload" and payload[2] == "nginx":
                return prefix + [os.path.join(wrapper_dir, "op_nginx_reload.sh")]
            if len(payload) == 3 and payload[1] == "reload" and payload[2] == "caddy":
                return prefix + [os.path.join(wrapper_dir, "op_caddy_reload.sh")]
            if len(payload) == 3 and payload[1] == "restart" and payload[2] == "nginx":
                return prefix + [os.path.join(wrapper_dir, "op_nginx_restart.sh")]
            if len(payload) == 3 and payload[1] == "restart" and payload[2] == "caddy":
                return prefix + [os.path.join(wrapper_dir, "op_caddy_restart.sh")]
        if sub_bin in ("ss", "/usr/bin/ss", "/bin/ss") and payload[1:] == ["-ltnp"]:
            return prefix + [os.path.join(wrapper_dir, "op_ports.sh")]
        if sub_bin in ("/usr/bin/certbot", "certbot") or (sub_bin in ("/usr/bin/env", "env") and len(payload) > 1 and payload[1] == "certbot"):
            cert_args = payload[1:] if sub_bin != "env" and sub_bin != "/usr/bin/env" else payload[2:]
            return prefix + [os.path.join(wrapper_dir, "op_ssltls.sh")] + cert_args
        if sub_bin in ("/bin/bash", "/bin/sh"):
            if any("install-docker.sh" in a for a in payload):
                return prefix + [os.path.join(wrapper_dir, "op_install_docker.sh")]
            if len(payload) == 3 and payload[1] == "-c":
                if payload[2] == "systemctl restart docker":
                    return prefix + ["/bin/systemctl", "restart", "docker"]
                if payload[2] == "systemctl restart containerd":
                    return prefix + ["/bin/systemctl", "restart", "containerd"]

    # AG-19: Route direct install-docker.sh invocations through op_install_docker.sh
    _inst_sub = args[idx:]
    if _inst_sub in (
        ["/opt/logxal/logxal-agent/install-docker.sh"],
        ["/bin/bash", "/opt/logxal/logxal-agent/install-docker.sh"],
        ["/bin/sh", "/opt/logxal/logxal-agent/install-docker.sh"],
    ):
        op_inst = os.path.join(wrapper_dir, "op_install_docker.sh")
        if has_sudo:
            return ["sudo", op_inst]
        if os.geteuid() != 0 and os.path.isfile(op_inst):
            return ["sudo", "-n", op_inst]
        return [op_inst] if os.path.isfile(op_inst) else args

    # Match certbot ... (route through confined op_ssltls.sh even without systemd-run wrapper)
    if len(_inst_sub) >= 2 and _inst_sub[0] in ("/usr/bin/certbot", "certbot"):
        return ["sudo", os.path.join(wrapper_dir, "op_ssltls.sh"), *_inst_sub[1:]]

    # Match sudo nginx -t
    if has_sudo and len(args) == 3 and args[1] in _NGINX_BINS and args[2] == "-t":
        return ["sudo", os.path.join(wrapper_dir, "op_nginx_test.sh")]

    # Match apachectl configtest / apache2ctl configtest / httpd -t (with or without sudo)
    if len(_inst_sub) == 2 and _inst_sub[0] in _APACHE_BINS and _inst_sub[1] in ("-t", "configtest"):
        return ["sudo", os.path.join(wrapper_dir, "op_apache_test.sh")]

    # Match sudo caddy reload --config /etc/caddy/Caddyfile
    if has_sudo and args[1:] in (
        ["caddy", "reload", "--config", "/etc/caddy/Caddyfile"],
        ["/usr/bin/caddy", "reload", "--config", "/etc/caddy/Caddyfile"],
        ["/usr/local/bin/caddy", "reload", "--config", "/etc/caddy/Caddyfile"],
    ):
        return ["sudo", os.path.join(wrapper_dir, "op_caddy_reload.sh")]

    # Match docker restart <container>
    if has_sudo and len(args) >= 3 and args[1] in _DOCKER_BINS and args[2] == "restart":
        if len(args) == 4:
            return ["sudo", os.path.join(wrapper_dir, "op_docker_restart.sh"), args[3]]

    # Match systemctl is-active <unit>
    if has_sudo and len(args) >= 3 and args[1] in _SYSTEMCTL_BINS and args[2] == "is-active":
        if len(args) == 4:
            return ["sudo", os.path.join(wrapper_dir, "op_systemctl_is_active.sh"), args[3]]

    # Match systemctl restart <unit> (handles all static + custom units & .service suffixes)
    if has_sudo and len(args) >= 3 and args[1] in _SYSTEMCTL_BINS and args[2] == "restart":
        if len(args) == 4:
            return ["sudo", os.path.join(wrapper_dir, "op_systemctl_restart.sh"), args[3]]

    # Match sudo systemctl reload nginx|caddy
    if has_sudo and len(args) == 4 and args[1] in _SYSTEMCTL_BINS and args[2] == "reload":
        if args[3] in ("nginx", "nginx.service"):
            return ["sudo", os.path.join(wrapper_dir, "op_nginx_reload.sh")]
        if args[3] in ("caddy", "caddy.service"):
            return ["sudo", os.path.join(wrapper_dir, "op_caddy_reload.sh")]

    # Match sudo ufw allow <port>[/<proto>] | status | --force enable | default deny incoming | default allow outgoing
    if has_sudo and len(args) >= 3 and args[1] in _UFW_BINS:
        sub_ufw = args[2:]
        op_ufw = os.path.join(wrapper_dir, "op_ufw.sh")
        if sub_ufw == ["status"]:
            return ["sudo", op_ufw, "status"]
        if sub_ufw == ["status", "verbose"]:
            return ["sudo", op_ufw, "status-verbose"]
        if sub_ufw == ["--force", "enable"]:
            return ["sudo", op_ufw, "enable"]
        if sub_ufw == ["default", "deny", "incoming"]:
            return ["sudo", op_ufw, "default-deny"]
        if sub_ufw == ["default", "allow", "outgoing"]:
            return ["sudo", op_ufw, "default-allow-outgoing"]
        if len(sub_ufw) == 2 and sub_ufw[0] == "allow":
            target = sub_ufw[1]
            if "/" in target:
                port_s, proto = target.split("/", 1)
                if port_s.isdigit() and proto in ("tcp", "udp"):
                    return ["sudo", op_ufw, "allow-port", port_s, proto]
            elif target.isdigit():
                return ["sudo", op_ufw, "allow-port", target, "tcp"]

    # P1-5: Rewrite whitelisted bare non-root commands through sudoers-ops/ wrappers when non-root
    if not has_sudo and os.geteuid() != 0:
        head_bin = args[0]

        def _nonroot_wrap(wrapper_name: str, extra: list[str] | None = None) -> Optional[list[str]]:
            wrapper_path = os.path.join(wrapper_dir, wrapper_name)
            if os.path.isfile(wrapper_path):
                return ["sudo", "-n", wrapper_path, *(extra or [])]
            return None

        if head_bin in _SYSTEMCTL_BINS and len(args) == 3:
            if args[1] == "restart":
                wrapped = _nonroot_wrap("op_systemctl_restart.sh", [args[2]])
                if wrapped is not None:
                    return wrapped
            elif args[1] == "reload":
                if args[2] in ("nginx", "nginx.service"):
                    wrapped = _nonroot_wrap("op_nginx_reload.sh")
                    if wrapped is not None:
                        return wrapped
                elif args[2] in ("caddy", "caddy.service"):
                    wrapped = _nonroot_wrap("op_caddy_reload.sh")
                    if wrapped is not None:
                        return wrapped
            elif args[1] == "is-active":
                wrapped = _nonroot_wrap("op_systemctl_is_active.sh", [args[2]])
                if wrapped is not None:
                    return wrapped
        elif head_bin in _NGINX_BINS and args[1:] == ["-t"]:
            wrapped = _nonroot_wrap("op_nginx_test.sh")
            if wrapped is not None:
                return wrapped
        elif head_bin in _APACHE_BINS and args[1:] in (["-t"], ["configtest"]):
            wrapped = _nonroot_wrap("op_apache_test.sh")
            if wrapped is not None:
                return wrapped
        elif head_bin in _CADDY_BINS and args[1:] == ["reload", "--config", "/etc/caddy/Caddyfile"]:
            wrapped = _nonroot_wrap("op_caddy_reload.sh")
            if wrapped is not None:
                return wrapped
        elif head_bin in _UFW_BINS:
            if args[1:] == ["status"]:
                wrapped = _nonroot_wrap("op_ufw.sh", ["status"])
                if wrapped is not None:
                    return wrapped
            elif args[1:] == ["status", "verbose"]:
                wrapped = _nonroot_wrap("op_ufw.sh", ["status-verbose"])
                if wrapped is not None:
                    return wrapped
            elif args[1:] == ["--force", "enable"]:
                wrapped = _nonroot_wrap("op_ufw.sh", ["enable"])
                if wrapped is not None:
                    return wrapped
            elif args[1:] == ["default", "deny", "incoming"]:
                wrapped = _nonroot_wrap("op_ufw.sh", ["default-deny"])
                if wrapped is not None:
                    return wrapped
            elif args[1:] == ["default", "allow", "outgoing"]:
                wrapped = _nonroot_wrap("op_ufw.sh", ["default-allow-outgoing"])
                if wrapped is not None:
                    return wrapped
        elif head_bin in _DOCKER_BINS:
            if args[1:] == ["info"]:
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["info"])
                if wrapped is not None:
                    return wrapped
            elif len(args) == 4 and args[1] == "info" and args[2] == "--format":
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["info", "--format", args[3]])
                if wrapped is not None:
                    return wrapped
            elif args[1:] == ["ps"]:
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["ps"])
                if wrapped is not None:
                    return wrapped
            elif len(args) == 3 and args[1] == "ps" and args[2] in ("-a", "--all"):
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["ps", args[2]])
                if wrapped is not None:
                    return wrapped
            elif len(args) == 5 and args[1] == "ps" and args[2] in ("-a", "--all") and args[3] == "--format":
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["ps", args[2], "--format", args[4]])
                if wrapped is not None:
                    return wrapped
            elif len(args) == 4 and args[1] == "ps" and args[2] == "--format":
                wrapped = _nonroot_wrap("op_docker_readonly.sh", ["ps", "--format", args[3]])
                if wrapped is not None:
                    return wrapped
            elif len(args) == 3 and args[1] == "restart":
                wrapped = _nonroot_wrap("op_docker_restart.sh", [args[2]])
                if wrapped is not None:
                    return wrapped
        elif head_bin in _JOURNALCTL_BINS:
            # Support canonical `journalctl [--no-pager] [--output=short-iso] -n <1..200> -u <unit> [-p <priority>]`
            j_tokens = args[1:]
            j_unit: Optional[str] = None
            j_lines: Optional[int] = None
            j_priority: Optional[str] = None
            j_ok = True
            ji = 0
            while ji < len(j_tokens):
                tok = j_tokens[ji]
                if tok in ("--no-pager", "--output=short-iso"):
                    ji += 1
                elif tok == "-n" and ji + 1 < len(j_tokens) and j_tokens[ji + 1].isdigit():
                    n_val = int(j_tokens[ji + 1])
                    if 1 <= n_val <= 200:
                        j_lines = n_val
                        ji += 2
                    else:
                        j_ok = False
                        break
                elif tok.startswith("-n") and tok[2:].isdigit():
                    n_val = int(tok[2:])
                    if 1 <= n_val <= 200:
                        j_lines = n_val
                        ji += 1
                    else:
                        j_ok = False
                        break
                elif tok == "-u" and ji + 1 < len(j_tokens):
                    j_unit = j_tokens[ji + 1]
                    ji += 2
                elif tok == "-p" and ji + 1 < len(j_tokens) and j_tokens[ji + 1] in ("err", "warning", "info"):
                    j_priority = j_tokens[ji + 1]
                    ji += 2
                else:
                    j_ok = False
                    break
            if j_ok and j_lines is not None and j_unit:
                extra_j = [j_unit]
                if j_lines != 50 or j_priority is not None:
                    extra_j.append(str(j_lines))
                    if j_priority is not None:
                        extra_j.append(j_priority)
                wrapped = _nonroot_wrap("op_journalctl.sh", extra_j)
                if wrapped is not None:
                    return wrapped

    return args


def _extract_restarted_target(args: list[str]) -> Optional[str]:
    """Normalize leading `sudo` and wrapper rewrites to detect service/container restarts."""
    if not args:
        return None
    idx = 0
    while idx < len(args) and args[idx] in ("sudo", "-n"):
        idx += 1
    sub = args[idx:]
    if not sub:
        return None
    head_token = sub[0]
    wrapper_name = _extract_anchored_sudoers_wrapper_name(head_token)
    if head_token in _SYSTEMCTL_BINS and len(sub) >= 3 and sub[1] == "restart":
        target = sub[2].strip()
        return target[:-8] if target.endswith(".service") else target
    if wrapper_name == "op_systemctl_restart.sh" and len(sub) >= 2:
        target = sub[1].strip()
        return target[:-8] if target.endswith(".service") else target
    if wrapper_name == "op_nginx_restart.sh":
        return "nginx"
    if wrapper_name == "op_caddy_restart.sh":
        return "caddy"
    if wrapper_name == "op_docker_restart.sh" and len(sub) >= 2:
        return sub[1]
    if head_token in _DOCKER_BINS and len(sub) >= 3 and sub[1] == "restart":
        return sub[2]
    return None


def _is_tail_read_invocation(args: list[str]) -> Optional[tuple[int, str]]:
    """Return `(lines, path)` if `args` represents a bounded `tail -n <N> <path>` read."""
    if not args:
        return None
    idx = 1 if (len(args) >= 2 and args[0] == "sudo") else 0
    sub = args[idx:]
    if len(sub) == 4 and sub[0] in _TAIL_BINS and sub[1] == "-n" and sub[2].isdigit():
        return int(sub[2]), sub[3]
    return None


@dataclass
class CommandResult:
    """Result of a command execution."""

    exit_code: int
    stdout: str
    stderr: str
    executed_at: str
    execution_duration_ms: int
    success: bool
    error: str | None = None


def execute_command(
    command_text: str,
    timeout_seconds: int | None = None,
    secret_ctx: Optional[dict] = None,
    watched_paths: Optional[list[str] | tuple[str, ...]] = None,
) -> CommandResult:
    """
    Execute a command safely using subprocess.

    Security constraints:
    - shlex.split() for argument parsing (NEVER shell=True)
    - Empty environment to prevent env variable leaks
    - 600-second hard timeout
    - Captures stdout and stderr
    """
    from datetime import datetime, timezone

    executed_at = datetime.now(timezone.utc).isoformat()
    start_time = time.monotonic()
    safe_cmd_log = _redact_command_for_log(command_text)
    temp_secret_paths: list[str] = []

    from utils.runtime_policy import is_remote_actions_disabled

    ks_disabled, ks_reason = is_remote_actions_disabled()
    if ks_disabled:
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"SECURITY REJECTION: {ks_reason}",
            executed_at=executed_at,
            execution_duration_ms=0,
            success=False,
            error="kill_switch_active",
        )

    try:
        # Parse command safely — NEVER use shell=True
        args = shlex.split(command_text)
        if not args:
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr="Empty command",
                executed_at=executed_at,
                execution_duration_ms=0,
                success=False,
                error="empty_command",
            )
        # Execute `tail -n <N> <path>` via canonical, O_NOFOLLOW reverse-EOF safe log reader
        tail_req = _is_tail_read_invocation(args)
        if tail_req is not None:
            tail_n, tail_path = tail_req
            watched = list(watched_paths or ())
            ok_tail, tail_out, tail_err = read_safe_log_tail(tail_path, lines=tail_n, watched_paths=watched)
            duration_ms = int((time.monotonic() - start_time) * 1000)
            return CommandResult(
                exit_code=0 if ok_tail else 1,
                stdout=scrub_secrets(tail_out)[:10000],
                stderr=scrub_secrets(tail_err)[:10000],
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=ok_tail,
            )

        # AG-06: Classify workload isolation requirement BEFORE sudoers wrapper mapping
        heavy_workload = is_heavy_workload(args)

        # Transparently map privileged operations to hardened sudoers-ops/ wrappers
        args = map_to_sudoers_wrapper(args)

        effective_timeout = DEFAULT_COMMAND_TIMEOUT
        if timeout_seconds is not None:
            effective_timeout = max(1, min(int(timeout_seconds), MAX_COMMAND_TIMEOUT))

        import sys

        env = SAFE_ENV.copy()
        # Inject the agent's virtual environment bin directory into the PATH
        # so internal commands like 'python3 -m executor.backup' use the agent's python.
        venv_bin = os.path.dirname(sys.executable)
        env["PATH"] = f"{venv_bin}:{env['PATH']}"

        args, _, env, temp_secret_paths = _prepare_command_secret_context(
            args,
            args,
            env,
            secret_ctx,
        )

        scoped_unit_candidate = f"logxal-job-{uuid.uuid4().hex[:12]}.scope" if heavy_workload else None
        try:
            effective_args, effective_env = build_isolated_command(
                args,
                env,
                is_heavy=heavy_workload,
                require_isolation=heavy_workload,
                unit_name=scoped_unit_candidate,
            )
        except IsolationUnavailableError as iso_exc:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(
                "isolated_runner_unavailable_fail_closed",
                command=safe_cmd_log,
                error=str(iso_exc),
            )
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr=scrub_secrets(str(iso_exc))[:10000],
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=False,
                error="isolation_unavailable",
            )

        effective_args = _attach_harden_unit(effective_args)
        scoped_unit = extract_scoped_unit_name(effective_args)

        logger.info("executing_command", command=safe_cmd_log, args=[_redact_command_for_log(a) for a in args])

        try:
            rc, out_text, err_text = _run_bounded_subprocess(
                effective_args,
                timeout=effective_timeout,
                env=effective_env,
                on_timeout=(lambda: stop_scoped_unit_sync(scoped_unit)) if scoped_unit else None,
            )
        except subprocess.TimeoutExpired:
            raise
        except Exception as run_exc:
            if effective_args != args:
                # AG-06: NEVER silently fall back into 64M monitoring cgroup for heavy workloads
                logger.error(
                    "isolated_runner_failed_fail_closed",
                    command=safe_cmd_log,
                    heavy=heavy_workload,
                    error=str(run_exc),
                )
                if scoped_unit:
                    stop_scoped_unit_sync(scoped_unit)
                duration_ms = int((time.monotonic() - start_time) * 1000)
                return CommandResult(
                    exit_code=-1,
                    stdout="",
                    stderr=scrub_secrets(
                        f"Isolated execution failed (fail-closed; refusing 64M daemon fallback): {run_exc}"
                    )[:10000],
                    executed_at=executed_at,
                    execution_duration_ms=duration_ms,
                    success=False,
                    error="isolation_failed",
                )
            raise

        duration_ms = int((time.monotonic() - start_time) * 1000)

        logger.info(
            "command_completed",
            command=safe_cmd_log,
            exit_code=rc,
            duration_ms=duration_ms,
            timeout_seconds=effective_timeout,
        )

        if rc == 0 and _extract_restarted_target(args) is not None:
            from utils.restart_grace import record_restart
            record_restart(command_text)

        return CommandResult(
            exit_code=rc,
            stdout=scrub_secrets(out_text)[:10000],  # Scrub + cap output at 10KB
            stderr=scrub_secrets(err_text)[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=rc == 0,
        )

    except subprocess.TimeoutExpired:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        logger.warning(
            "command_timeout",
            command=safe_cmd_log,
            timeout=effective_timeout,
        )
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"Command timed out after {effective_timeout} seconds",
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="timeout",
        )

    except FileNotFoundError:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        logger.error("command_not_found", command=safe_cmd_log)
        return CommandResult(
            exit_code=-1,
            stdout="",
            # pyrefly: ignore [unbound-name]
            stderr=scrub_secrets(f"Command not found: {args[0] if args else safe_cmd_log}")[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="not_found",
        )

    except Exception as e:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        logger.error("command_execution_error", command=safe_cmd_log, error=str(e))
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=scrub_secrets(str(e))[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="execution_error",
        )
    finally:
        _shred_temp_paths(temp_secret_paths)


def build_containment_argv(
    action_type: str,
    action_args_json: object,
    *,
    trusted_ips: list[str] | tuple[str, ...] | None = None,
) -> tuple[bool, list[str], str]:
    """Validate structured containment arguments and build a shell-free wrapper argv."""
    from executor.whitelist import validate_containment_action

    ok, clean_args, reason = validate_containment_action(
        action_type,
        action_args_json,
        trusted_ips=trusted_ips,
    )
    if not ok:
        return False, [], reason

    wrapper_dir = _resolve_sudoers_wrapper_dir()
    if action_type == "contain_block_ip":
        wrapper = os.path.join(wrapper_dir, "op_ufw.sh")
        subargs = ["deny-ip", str(clean_args["ip"])]
    elif action_type == "contain_unblock_ip":
        wrapper = os.path.join(wrapper_dir, "op_ufw.sh")
        subargs = ["unblock-ip", str(clean_args["ip"])]
    elif action_type == "contain_freeze_process":
        wrapper = os.path.join(wrapper_dir, "op_contain_proc.sh")
        subargs = ["freeze-pid", str(clean_args["pid"]), str(clean_args["expected_comm"])]
        if clean_args.get("expected_starttime"):
            subargs.append(str(clean_args["expected_starttime"]))
    elif action_type == "contain_resume_process":
        wrapper = os.path.join(wrapper_dir, "op_contain_proc.sh")
        subargs = ["resume-pid", str(clean_args["pid"]), str(clean_args["expected_comm"])]
        if clean_args.get("expected_starttime"):
            subargs.append(str(clean_args["expected_starttime"]))
    elif action_type == "contain_terminate_process":
        wrapper = os.path.join(wrapper_dir, "op_contain_proc.sh")
        subargs = ["terminate-pid", str(clean_args["pid"]), str(clean_args["expected_comm"])]
        if clean_args.get("expected_starttime"):
            subargs.append(str(clean_args["expected_starttime"]))
    else:
        return False, [], f"Unsupported containment action_type: {action_type}"

    if not os.path.isfile(wrapper):
        return False, [], f"Containment wrapper missing: {wrapper}"

    argv = ["sudo", "-n", wrapper, *subargs] if os.geteuid() != 0 else [wrapper, *subargs]
    return True, argv, ""


def execute_containment_action(
    action_type: str,
    action_args_json: object,
    timeout_seconds: int | None = None,
    *,
    trusted_ips: list[str] | tuple[str, ...] | None = None,
) -> CommandResult:
    """Execute a structured containment playbook via root-owned wrappers (never shell=True)."""
    from datetime import datetime, timezone
    from utils.redactor import scrub_secrets
    from utils.runtime_policy import is_remote_actions_disabled

    executed_at = datetime.now(timezone.utc).isoformat()
    start_time = time.monotonic()

    ks_disabled, ks_reason = is_remote_actions_disabled()
    if ks_disabled:
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"SECURITY REJECTION: {ks_reason}",
            executed_at=executed_at,
            execution_duration_ms=0,
            success=False,
            error="remote_actions_disabled",
        )

    ok, argv, reason = build_containment_argv(
        action_type,
        action_args_json,
        trusted_ips=trusted_ips,
    )
    if not ok:
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"SECURITY REJECTION: {reason}",
            executed_at=executed_at,
            execution_duration_ms=0,
            success=False,
            error="containment_validation_rejected",
        )

    effective_timeout = max(5, min(int(timeout_seconds or 30), 120))
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            env=SAFE_ENV.copy(),
            shell=False,
        )
        duration_ms = int((time.monotonic() - start_time) * 1000)
        stdout = scrub_secrets((proc.stdout or "")[:10000])
        stderr = scrub_secrets((proc.stderr or "")[:10000])
        return CommandResult(
            exit_code=proc.returncode,
            stdout=stdout,
            stderr=stderr,
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=(proc.returncode == 0),
            error=None if proc.returncode == 0 else "containment_command_failed",
        )
    except subprocess.TimeoutExpired:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"Containment command timed out after {effective_timeout}s",
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="timeout",
        )
    except FileNotFoundError as exc:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=scrub_secrets(f"Containment binary not found: {exc}")[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="not_found",
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=scrub_secrets(str(exc)),
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="execution_error",
        )


STREAM_FLUSH_INTERVAL_SECONDS = 0.5
STREAM_FLUSH_MAX_BYTES = 4096
STREAM_THROTTLE_BYTES_PER_SEC = 32 * 1024  # 32 KB/s max stream rate
STREAM_TAIL_CAP_BYTES = 32 * 1024  # Bounded tail retained in agent RAM


async def execute_command_streaming(
    command_text: str,
    timeout_seconds: int | None = None,
    on_chunk: Optional[Callable[[str, int], Awaitable[None]]] = None,
    cancel_event: Optional[asyncio.Event] = None,
    flush_interval_seconds: float = STREAM_FLUSH_INTERVAL_SECONDS,
    flush_max_bytes: int = STREAM_FLUSH_MAX_BYTES,
    max_bytes_per_sec: int = STREAM_THROTTLE_BYTES_PER_SEC,
    merge_stderr: bool = True,
    secret_ctx: Optional[dict] = None,
    watched_paths: Optional[list[str] | tuple[str, ...]] = None,
) -> CommandResult:
    """Execute a whitelisted command asynchronously with incremental log streaming.

    - Strictly shell=False via asyncio.create_subprocess_exec(*args)
    - Flushes buffered stdout/stderr chunks every 500ms or 4 KB
    - Enforces 32 KB/s output throttle to protect VPS CPU, bandwidth, and Redis memory
    - Supports immediate SIGTERM cancellation via cancel_event
    - Retains only a bounded 32 KB tail in memory (~50-85 MB steady-state agent RSS target)
    """
    from datetime import datetime, timezone
    import sys

    executed_at = datetime.now(timezone.utc).isoformat()
    start_time = time.monotonic()
    effective_timeout = DEFAULT_COMMAND_TIMEOUT
    if timeout_seconds is not None:
        effective_timeout = max(1, min(int(timeout_seconds), MAX_COMMAND_TIMEOUT))

    args: list[str] = []
    proc: Optional[asyncio.subprocess.Process] = None
    tail_buf = bytearray()
    err_tail_buf = bytearray()
    safe_cmd_log = _redact_command_for_log(command_text)
    temp_secret_paths: list[str] = []

    from utils.runtime_policy import is_remote_actions_disabled

    ks_disabled, ks_reason = is_remote_actions_disabled()
    if ks_disabled:
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=f"SECURITY REJECTION: {ks_reason}",
            executed_at=executed_at,
            execution_duration_ms=0,
            success=False,
            error="kill_switch_active",
        )

    try:
        args = shlex.split(command_text)
        tail_req = _is_tail_read_invocation(args)
        if tail_req is not None:
            tail_n, tail_path = tail_req
            watched = list(watched_paths or ())
            ok_tail, tail_out, tail_err = await asyncio.to_thread(
                read_safe_log_tail,
                tail_path,
                lines=tail_n,
                watched_paths=watched,
            )
            duration_ms = int((time.monotonic() - start_time) * 1000)
            return CommandResult(
                exit_code=0 if ok_tail else 1,
                stdout=scrub_secrets(tail_out)[:10000],
                stderr=scrub_secrets(tail_err)[:10000],
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=ok_tail,
            )

        # AG-06: Classify workload isolation requirement BEFORE sudoers wrapper mapping
        heavy_workload = is_heavy_workload(args)

        args = map_to_sudoers_wrapper(args)
        if not args:
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr="Empty command",
                executed_at=executed_at,
                execution_duration_ms=0,
                success=False,
                error="empty_command",
            )

        env = SAFE_ENV.copy()
        venv_bin = os.path.dirname(sys.executable)
        env["PATH"] = f"{venv_bin}:{env['PATH']}"

        args, _, env, temp_secret_paths = _prepare_command_secret_context(
            args,
            args,
            env,
            secret_ctx,
        )

        scoped_unit_candidate = f"logxal-job-{uuid.uuid4().hex[:12]}.scope" if heavy_workload else None
        try:
            effective_args, effective_env = build_isolated_command(
                args,
                env,
                is_heavy=heavy_workload,
                require_isolation=heavy_workload,
                unit_name=scoped_unit_candidate,
            )
        except IsolationUnavailableError as iso_exc:
            duration_ms = int((time.monotonic() - start_time) * 1000)
            logger.error(
                "isolated_stream_runner_unavailable_fail_closed",
                command=safe_cmd_log,
                error=str(iso_exc),
            )
            return CommandResult(
                exit_code=-1,
                stdout="",
                stderr=scrub_secrets(str(iso_exc))[:10000],
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=False,
                error="isolation_unavailable",
            )

        effective_args = _attach_harden_unit(effective_args)
        scoped_unit = extract_scoped_unit_name(effective_args)
        stderr_target = asyncio.subprocess.STDOUT if merge_stderr else asyncio.subprocess.PIPE
        spawn_kwargs = {"start_new_session": True} if os.name == "posix" else {}
        try:
            proc = await asyncio.create_subprocess_exec(
                *effective_args,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=stderr_target,
                env=effective_env,
                **spawn_kwargs,
            )
        except Exception as spawn_exc:
            if effective_args != args:
                # AG-06: NEVER silently fall back into 64M monitoring cgroup
                logger.error(
                    "isolated_stream_runner_failed_fail_closed",
                    command=safe_cmd_log,
                    heavy=heavy_workload,
                    error=str(spawn_exc),
                )
                if scoped_unit:
                    await stop_scoped_unit_async(scoped_unit)
                duration_ms = int((time.monotonic() - start_time) * 1000)
                return CommandResult(
                    exit_code=-1,
                    stdout="",
                    stderr=scrub_secrets(
                        f"Isolated streaming execution failed (fail-closed; refusing 64M daemon fallback): {spawn_exc}"
                    )[:10000],
                    executed_at=executed_at,
                    execution_duration_ms=duration_ms,
                    success=False,
                    error="isolation_failed",
                )
            raise

        seq = 0
        pending = bytearray()
        last_flush = time.monotonic()
        rate_window_start = last_flush
        rate_window_bytes = 0
        cancelled = False
        timed_out = False

        async def _flush(force: bool = False) -> None:
            nonlocal seq, last_flush, rate_window_start, rate_window_bytes
            if not pending:
                return
            now = time.monotonic()
            if not force and len(pending) < flush_max_bytes and (now - last_flush) < flush_interval_seconds:
                return

            # Enforce 32 KB/s throttle window
            if now - rate_window_start >= 1.0:
                rate_window_start = now
                rate_window_bytes = 0
            if max_bytes_per_sec > 0 and rate_window_bytes + len(pending) > max_bytes_per_sec:
                sleep_for = max(0.05, 1.0 - (now - rate_window_start))
                await asyncio.sleep(min(sleep_for, 1.0))
                rate_window_start = time.monotonic()
                rate_window_bytes = 0

            data = bytes(pending)
            pending.clear()
            rate_window_bytes += len(data)
            last_flush = time.monotonic()

            if on_chunk is not None:
                text = scrub_secrets(data.decode("utf-8", errors="replace"))
                try:
                    await on_chunk(text, seq)
                except Exception as cb_exc:
                    logger.debug("stream_chunk_callback_failed", seq=seq, error=str(cb_exc))
                seq += 1

        async def _terminate_proc() -> None:
            if proc is None or proc.returncode is not None:
                return
            # AG-06: Stop transient systemd unit via privileged helper first so root-wrapped
            # process trees are cleanly terminated even when unprivileged killpg gets PermissionError.
            if scoped_unit:
                await stop_scoped_unit_async(scoped_unit)
            try:
                if os.name == "posix" and proc.pid:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                    except (ProcessLookupError, PermissionError, OSError):
                        proc.terminate()
                else:
                    proc.terminate()
            except (ProcessLookupError, PermissionError):
                if not scoped_unit:
                    return
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                if scoped_unit:
                    await stop_scoped_unit_async(scoped_unit)
                try:
                    if os.name == "posix" and proc.pid:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except (ProcessLookupError, PermissionError, OSError):
                            proc.kill()
                    else:
                        proc.kill()
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except (ProcessLookupError, PermissionError, asyncio.TimeoutError):
                    pass

        if proc.stdout is None:
            raise RuntimeError("Command stdout pipe missing")
        deadline = start_time + effective_timeout

        async def _drain_separate_stderr() -> None:
            if merge_stderr or proc is None or proc.stderr is None:
                return
            while True:
                ebytes = await proc.stderr.read(4096)
                if not ebytes:
                    break
                err_tail_buf.extend(ebytes)
                if len(err_tail_buf) > 10000:
                    del err_tail_buf[: len(err_tail_buf) - 10000]

        stderr_drain_task = (
            asyncio.create_task(_drain_separate_stderr())
            if (not merge_stderr and proc.stderr is not None)
            else None
        )

        try:
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    await _terminate_proc()
                    break

                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    await _terminate_proc()
                    break

                read_timeout = min(flush_interval_seconds, remaining)
                try:
                    chunk_bytes = await asyncio.wait_for(
                        proc.stdout.read(flush_max_bytes),
                        timeout=read_timeout,
                    )
                except asyncio.TimeoutError:
                    await _flush(force=True)
                    continue

                if not chunk_bytes:
                    break

                pending.extend(chunk_bytes)
                tail_buf.extend(chunk_bytes)
                if len(tail_buf) > STREAM_TAIL_CAP_BYTES:
                    del tail_buf[: len(tail_buf) - STREAM_TAIL_CAP_BYTES]

                if len(pending) >= flush_max_bytes or (time.monotonic() - last_flush) >= flush_interval_seconds:
                    await _flush(force=True)

            await _flush(force=True)

            if not cancelled and not timed_out:
                rem = max(0.1, deadline - time.monotonic())
                try:
                    await asyncio.wait_for(proc.wait(), timeout=rem)
                except asyncio.TimeoutError:
                    timed_out = True
                    await _terminate_proc()
            if stderr_drain_task is not None:
                try:
                    await asyncio.wait_for(stderr_drain_task, timeout=2.0)
                except Exception:
                    stderr_drain_task.cancel()
        except asyncio.CancelledError:
            await _terminate_proc()
            if stderr_drain_task is not None and not stderr_drain_task.done():
                stderr_drain_task.cancel()
            raise

        duration_ms = int((time.monotonic() - start_time) * 1000)
        tail_text = scrub_secrets(tail_buf.decode("utf-8", errors="replace"))
        err_tail_text = scrub_secrets(err_tail_buf.decode("utf-8", errors="replace"))

        if cancelled:
            return CommandResult(
                exit_code=-15,
                stdout=tail_text,
                stderr=err_tail_text or "Command cancelled by server request",
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=False,
                error="cancelled",
            )

        if timed_out:
            return CommandResult(
                exit_code=-1,
                stdout=tail_text,
                stderr=err_tail_text or f"Command timed out after {effective_timeout} seconds",
                executed_at=executed_at,
                execution_duration_ms=duration_ms,
                success=False,
                error="timeout",
            )

        rc = proc.returncode if proc.returncode is not None else -1
        if rc == 0 and _extract_restarted_target(args) is not None:
            from utils.restart_grace import record_restart
            record_restart(command_text)

        return CommandResult(
            exit_code=rc,
            stdout=tail_text,
            stderr=(err_tail_text if not merge_stderr else ("" if rc == 0 else tail_text[-10000:])),
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=rc == 0,
        )

    except FileNotFoundError:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        return CommandResult(
            exit_code=-1,
            stdout="",
            stderr=scrub_secrets(f"Command not found: {args[0] if args else safe_cmd_log}")[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="not_found",
        )
    except Exception as exc:
        duration_ms = int((time.monotonic() - start_time) * 1000)
        logger.error("streaming_command_execution_error", command=safe_cmd_log, error=str(exc))
        return CommandResult(
            exit_code=-1,
            stdout=scrub_secrets(tail_buf.decode("utf-8", errors="replace"))[:10000],
            stderr=scrub_secrets(str(exc))[:10000],
            executed_at=executed_at,
            execution_duration_ms=duration_ms,
            success=False,
            error="execution_error",
        )
    finally:
        _shred_temp_paths(temp_secret_paths)

ALLOWED_WRITE_DIRECTORIES = [
    "/etc/nginx/sites-available/",
    "/etc/nginx/sites-enabled/",
    "/etc/nginx/conf.d/",
    "/etc/caddy/sites/",
    "/opt/logxal-apps/",
]

def _privileged_write_file(path: str, content: str) -> dict:
    """Fallback write for root-owned files/directories using sudoers wrapper op_cp.sh."""
    import subprocess
    import tempfile

    wrapper_dir = "/opt/logxal/logxal-agent/sudoers-ops"
    if not os.path.isdir(wrapper_dir):
        candidate = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sudoers-ops")
        if os.path.isdir(candidate):
            wrapper_dir = candidate

    op_cp = os.path.join(wrapper_dir, "op_cp.sh")
    op_chmod = os.path.join(wrapper_dir, "op_chmod.sh")

    if not os.path.isfile(op_cp):
        return {"success": False, "error": f"Permission denied writing {path} and privileged wrapper {op_cp} not found"}

    tmp_path = None
    try:
        old_umask = os.umask(0o077)
        try:
            with tempfile.NamedTemporaryFile(mode="w", dir=_secret_tmp_dir(), prefix="logxal_wf_", delete=False) as tf:
                tf.write(content)
                tmp_path = tf.name
        finally:
            os.umask(old_umask)

        os.chmod(tmp_path, 0o600)

        cp_cmd = ["sudo", "-n", op_cp, tmp_path, path]
        res = subprocess.run(cp_cmd, capture_output=True, text=True, timeout=15)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or f"exit code {res.returncode}").strip()
            return {"success": False, "error": f"Privileged write failed: {err}"}

        if os.path.isfile(op_chmod):
            # Never world-writable (0666): restrict app/secret files to 0600, nginx/caddy configs to 0644
            mode = "0600" if path.startswith("/opt/logxal-apps/") else "0644"
            subprocess.run(["sudo", "-n", op_chmod, mode, path], capture_output=True, timeout=10)

        return {"success": True}
    except Exception as exc:
        return {"success": False, "error": f"Privileged write error: {str(exc)}"}
    finally:
        if tmp_path:
            _shred_temp_paths([tmp_path])


def _default_write_mode(path: str) -> int:
    base = os.path.basename(path)
    if base.startswith(".env") or base.endswith(".env") or ".env." in base:
        return 0o600
    if path.startswith(("/etc/nginx/", "/etc/caddy/")):
        return 0o644
    return 0o640


def atomic_write_text(path: str, content: str, mode: int | None = None) -> None:
    """Atomically write UTF-8 text via temp file + flush + fsync + os.replace()."""
    import errno

    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    if os.path.islink(path):
        raise OSError(errno.ELOOP, "Symlink target denied", path)

    target_mode = mode if mode is not None else _default_write_mode(path)
    tmp_path: Optional[str] = os.path.join(
        parent, f".{os.path.basename(path)}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    old_umask = os.umask(0o077)
    fd = -1
    try:
        fd = os.open(tmp_path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, target_mode)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        os.umask(old_umask)
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def validate_write_file_path(path: object) -> tuple[bool, str]:
    """Validate that a target write path is strictly confined inside ALLOWED_WRITE_DIRECTORIES without symlinks."""
    if not isinstance(path, str) or not path or "\x00" in path or not path.startswith("/"):
        return False, f"Write denied: {path} is outside allowed directories"

    if not any(path.startswith(allowed) for allowed in ALLOWED_WRITE_DIRECTORIES):
        return False, f"Write denied: {path} is outside allowed directories"

    if ".." in path.split("/"):
        return False, "Path traversal detected"

    real_path = os.path.realpath(path)
    allowed = False
    for allowed_dir in ALLOWED_WRITE_DIRECTORIES:
        real_dir = os.path.realpath(allowed_dir)
        try:
            if real_path != real_dir and os.path.commonpath([real_path, real_dir]) == real_dir:
                allowed = True
                break
        except ValueError:
            continue
    if not allowed:
        return False, "Path traversal detected"

    if os.path.islink(path):
        return False, "Symlink target denied"

    return True, ""


def execute_write_file(path: str, content: str) -> dict:
    """Write content to a file with canonical directory confinement and O_NOFOLLOW symlink defense."""
    import errno

    ok, err = validate_write_file_path(path)
    if not ok:
        return {"success": False, "error": err}

    try:
        atomic_write_text(path, content)
        return {"success": True}
    except OSError as e:
        if getattr(e, "errno", None) == errno.ELOOP:
            return {"success": False, "error": "Symlink target denied"}
        if isinstance(e, PermissionError) or getattr(e, "errno", None) == errno.EACCES or "permission denied" in str(e).lower():
            return _privileged_write_file(path, content)
        return {"success": False, "error": str(e)}
    except Exception as e:
        return {"success": False, "error": str(e)}
