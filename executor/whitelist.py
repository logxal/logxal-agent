"""
logxal Agent — Command Whitelist Validation

Validates commands against the server's whitelist and blocks
shell metacharacters unconditionally.

Security: This is the FIRST line of defense before any command execution.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shlex
from pathlib import PurePosixPath
from urllib.parse import urlparse

from utils.logger import get_logger
from executor.safe_log_reader import is_sensitive_log_path_denied, normalize_and_validate_log_path

LOCAL_POLICY_VERSION = "2026-12-v1"
_SYSTEMD_UNIT_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,63}$")
_STATIC_ALLOWED_SYSTEMD_UNITS = frozenset({
    "nginx", "nginx.service",
    "caddy", "caddy.service",
    "haproxy", "haproxy.service",
    "traefik", "traefik.service",
    "apache2", "apache2.service",
    "httpd", "httpd.service",
    "supervisor", "supervisor.service",
    "supervisord", "supervisord.service",
    "prometheus", "prometheus.service",
    "grafana-server", "grafana-server.service",
    "postgresql", "postgresql.service",
    "mysql", "mysql.service",
    "mariadb", "mariadb.service",
    "redis", "redis.service",
    "redis-server", "redis-server.service",
    "mongod", "mongod.service",
    "rabbitmq-server", "rabbitmq-server.service",
    "elasticsearch", "elasticsearch.service",
    "docker", "docker.service",
    "containerd", "containerd.service",
    "fail2ban", "fail2ban.service",
    "unattended-upgrades", "unattended-upgrades.service",
    "logxal-agent", "logxal-agent.service",
})

_CANONICAL_SUDOERS_OPS_DIR = "/opt/logxal/logxal-agent/sudoers-ops"
_LOCAL_SUDOERS_OPS_DIR = os.path.realpath(
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sudoers-ops")
)
_DOCKER_BINS = frozenset({"docker", "/usr/bin/docker", "/bin/docker", "/usr/local/bin/docker"})
_PYTHON_BINS = frozenset({
    "python3", "python",
    "/usr/bin/python3", "/usr/bin/python",
    "/usr/local/bin/python3", "/usr/local/bin/python",
    "/opt/logxal/logxal-agent/venv/bin/python3",
    "/opt/logxal/logxal-agent/venv/bin/python",
})
_SYSTEMCTL_BINS = frozenset({"systemctl", "/bin/systemctl", "/usr/bin/systemctl"})
_JOURNALCTL_BINS = frozenset({"journalctl", "/bin/journalctl", "/usr/bin/journalctl"})
_TAIL_BINS = frozenset({"tail", "/usr/bin/tail", "/bin/tail"})
_GIT_BINS = frozenset({"git", "/usr/bin/git", "/bin/git", "/usr/local/bin/git"})
_RAILPACK_BINS = frozenset({"railpack", "/usr/local/bin/railpack", "/usr/bin/railpack"})


def _extract_anchored_sudoers_wrapper_name(raw_path: str) -> str:
    """Return wrapper script basename only when anchored directly inside canonical or repo sudoers-ops/."""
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

logger = get_logger("executor.whitelist")
DEPLOYMENT_ROOT = PurePosixPath("/opt/logxal-apps")

MANAGED_FILE_PREFIXES = (
    "/etc/nginx/",
    "/etc/caddy/",
    "/opt/logxal-apps/",
    "/var/log/logxal/",
)
MANAGED_FILE_ROOTS = frozenset(p.rstrip("/") for p in MANAGED_FILE_PREFIXES)
ALLOWED_CHMOD_MODES = frozenset({"0600", "600", "0640", "640", "0644", "644", "0750", "750", "0755", "755"})
_DOMAIN_VAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_EMAIL_VAL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_NUM_VAL_RE = re.compile(r"^\d+(\.\d+)?$")
_PROJ_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_SAFE_SYSTEMD_PROP_RE = re.compile(
    r"^--property=(Type=oneshot|(MemoryHigh|MemoryMax|CPUQuota|TasksMax)=[0-9]+[KMG%]?)$"
)

CONTAINMENT_ACTION_TYPES = frozenset({
    "contain_block_ip",
    "contain_unblock_ip",
    "contain_freeze_process",
    "contain_resume_process",
    "contain_terminate_process",
})

PROTECTED_CONTAINMENT_DAEMONS = frozenset({
    "systemd",
    "systemd-journal",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "systemd-network",
    "systemd-resolve",
    "init",
    "sshd",
    "logxal-agent",
    "postgres",
    "postgresql",
    "mysqld",
    "mariadbd",
    "mongod",
    "redis-server",
    "dockerd",
    "docker-proxy",
    "containerd",
    "containerd-shim",
    "nginx",
    "caddy",
    "apache2",
    "httpd",
    "cron",
    "crond",
    "ufw",
    "iptables",
    "nft",
    "sudo",
    "su",
    "polkitd",
    "dbus-daemon",
    "rsyslogd",
    "fail2ban-server",
})

_CONTAINMENT_COMM_RE = re.compile(r"^[A-Za-z0-9._:@ +-]{1,64}$")


def validate_containment_ip(
    raw_ip: object,
    *,
    trusted_ips: list[str] | tuple[str, ...] | None = None,
    enforce_trusted: bool = True,
) -> tuple[bool, str, str]:
    """Validate a single public IPv4/IPv6 host target for firewall containment."""
    if not isinstance(raw_ip, str):
        return False, "", "IP target must be a string"
    cleaned = raw_ip.strip()
    if not cleaned or cleaned.startswith("-") or "/" in cleaned or any(c.isspace() for c in cleaned):
        return False, "", f"Invalid single host IP target: '{raw_ip}'"
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, "", f"Invalid IP address: '{cleaned}'"
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if (
        not ip_obj.is_global
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False, "", f"Non-public IP address cannot be targeted: {ip_obj}"

    if enforce_trusted and trusted_ips:
        for raw_entry in trusted_ips:
            if not isinstance(raw_entry, str) or not raw_entry.strip():
                continue
            try:
                net = ipaddress.ip_network(raw_entry.strip(), strict=False)
            except ValueError:
                continue
            if net.prefixlen == 0 or net.is_unspecified or net.is_multicast:
                continue
            if ip_obj in net:
                return False, "", f"IP {ip_obj} matches configured security_trusted_ips ({raw_entry.strip()})"

    return True, str(ip_obj), ""


def validate_containment_process(
    raw_pid: object,
    raw_expected_comm: object,
    raw_expected_starttime: object = None,
) -> tuple[bool, int, str, str]:
    """Validate PID >= 100 and non-protected expected_comm (plus optional starttime) for containment."""
    if isinstance(raw_pid, bool) or not isinstance(raw_pid, (int, str)):
        return False, 0, "", "PID must be an integer >= 100"
    try:
        pid = int(raw_pid)
    except (TypeError, ValueError):
        return False, 0, "", f"Invalid PID: '{raw_pid}'"
    if isinstance(raw_pid, str) and not raw_pid.strip().isdigit():
        return False, 0, "", f"Invalid PID: '{raw_pid}'"
    if pid < 100 or pid > 4_194_304:
        return False, 0, "", f"Protected or out-of-range PID (must be 100..4194304): {pid}"

    if not isinstance(raw_expected_comm, str):
        return False, 0, "", "expected_comm must be a string"
    comm = raw_expected_comm.strip()
    if not comm or "/" in comm or not _CONTAINMENT_COMM_RE.match(comm):
        return False, 0, "", f"Invalid expected_comm: '{raw_expected_comm}'"
    if comm.lower() in PROTECTED_CONTAINMENT_DAEMONS:
        return False, 0, "", f"Protected system daemon cannot be targeted: {comm}"

    if raw_expected_starttime is not None:
        st_str = str(raw_expected_starttime).strip()
        if st_str and (not st_str.isdigit() or len(st_str) > 32):
            return False, 0, "", f"Invalid expected_starttime: '{raw_expected_starttime}'"

    return True, pid, comm, ""


def validate_containment_action(
    action_type: str,
    action_args_json: object,
    *,
    trusted_ips: list[str] | tuple[str, ...] | None = None,
) -> tuple[bool, dict, str]:
    """Strictly validate structured Phase 3 containment action payloads."""
    if action_type not in CONTAINMENT_ACTION_TYPES:
        return False, {}, f"Unknown containment action_type: {action_type}"
    if not isinstance(action_args_json, dict):
        return False, {}, "Containment action requires structured object action_args_json"

    if action_type in ("contain_block_ip", "contain_unblock_ip"):
        ok, canonical_ip, reason = validate_containment_ip(
            action_args_json.get("ip"),
            trusted_ips=trusted_ips,
            enforce_trusted=(action_type == "contain_block_ip"),
        )
        if not ok:
            return False, {}, reason
        out: dict = {"ip": canonical_ip}
        if action_type == "contain_block_ip":
            ttl = action_args_json.get("ttl_minutes", 60)
            if isinstance(ttl, bool) or not isinstance(ttl, int) or not (5 <= ttl <= 1440):
                return False, {}, f"Invalid ttl_minutes (must be integer 5..1440): {ttl}"
            out["ttl_minutes"] = ttl
        return True, out, ""

    raw_st = action_args_json.get("expected_starttime")
    ok_p, pid, comm, reason_p = validate_containment_process(
        action_args_json.get("pid"),
        action_args_json.get("expected_comm"),
        raw_st,
    )
    if not ok_p:
        return False, {}, reason_p
    proc_out: dict = {"pid": pid, "expected_comm": comm}
    if raw_st is not None and str(raw_st).strip():
        proc_out["expected_starttime"] = str(raw_st).strip()
    return True, proc_out, ""


_DOCKER_IMAGE_REF_RE = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]+)?/)?[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*(?:/[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)*(?::[A-Za-z0-9_.-]{1,128}|@sha256:[a-fA-F0-9]{64})?$"
)
_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_DOCKER_DB_IMAGE_RE = re.compile(r"^(?:postgres|mysql|mariadb|mongo):[A-Za-z0-9._-]{1,64}$")
_PKILL_COMPOSE_PATTERN_RE = re.compile(r"^docker compose(?: [A-Za-z0-9_./:= -]{1,180})?$")

_BENIGN_SUPPRESSION_TOKENS = frozenset({
    "2>/dev/null", ">/dev/null", "1>/dev/null", "2>&1", "1>&2", "1>&1",
})

_BACKUP_ALLOWED_HOST_PREFIXES = (
    "/opt/logxal-apps/",
    "/var/lib/docker/volumes/",
    "/var/lib/",
    "/srv/",
)
_BACKUP_DENIED_PREFIXES = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/var/log",
    "/var/run",
    "/run",
    "/var/lib/logxal",
    "/var/lib/dpkg",
    "/var/lib/apt",
    "/var/lib/systemd",
    "/var/lib/AccountsService",
)
_BACKUP_SENSITIVE_MARKERS = (
    ".env",
    "config.env",
    "secrets.",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
)
_BACKUP_SENSITIVE_EXTS = (".age", ".key", ".pem", ".p12", ".pfx")

EXACT_SAFE_COMMANDS: frozenset[str] = frozenset({
    "docker --version",
    "docker compose version",
    "docker buildx version",
    "docker info",
    "docker info --format '{{.ServerVersion}}'",
    "docker info --format '{{.CgroupDriver}}'",
    "docker builder prune -f",
    "docker builder prune -af",
    "docker image prune -f",
    "docker image prune -af",
    "docker image prune -f --filter dangling=true",
    "docker container prune -f",
    "docker volume prune -f",
    "docker system prune -af",
    "docker system prune -f",
    "docker system prune -af --filter until=168h --filter label!=logxal.retain=true",
    "docker builder prune -af --filter until=168h",
    "docker network create logxal-net",
    "sudo /opt/logxal/logxal-agent/install-docker.sh",
    "/opt/logxal/logxal-agent/install-docker.sh",
    "/bin/bash /opt/logxal/logxal-agent/install-docker.sh",
    "/bin/sh /opt/logxal/logxal-agent/install-docker.sh",
    "sudo systemctl enable --now docker containerd",
    "sudo systemctl start docker containerd",
    "sudo systemctl start docker",
    "sudo systemctl start containerd",
    "sudo systemctl stop docker containerd",
    "sudo systemctl stop docker",
    "sudo systemctl restart containerd",
    "sudo systemctl restart docker",
    "sudo systemctl restart logxal-agent",
    "sudo /bin/systemctl restart logxal-agent",
    "sudo systemctl restart logxal-agent.service",
    "sudo /bin/systemctl restart logxal-agent.service",
    "sudo /usr/bin/systemd-run --wait /bin/bash /opt/logxal/logxal-agent/audit.sh",
})
_EXACT_SAFE_TOKEN_TUPLES: frozenset[tuple[str, ...]] = frozenset(
    tuple(shlex.split(cmd)) for cmd in EXACT_SAFE_COMMANDS
)

# Shell metacharacters that are ALWAYS blocked, regardless of whitelist
BLOCKED_METACHARACTERS = [
    "|", ";", "&&", "||", ">", "<", "`", "$(",
    "\n", "\r", "\x00",  # Newline injection and null bytes
]

def is_command_safe(command_text: str) -> tuple[bool, str]:
    """
    Check if a command contains dangerous shell metacharacters.

    IMPORTANT: runner.py always uses shell=False + shlex.split(), so meta
    operators like >, 2>&1, ||, && are NEVER interpreted by a shell — they
    become literal argv tokens.  Therefore:
      * Redirect-looking tokens (>/>>/2>&1 etc) and boolean shells (||/&&)
        are STRIPPED before the danger check, because without shell=True
        they are inert argv strings, not injection vectors.
      * Shell-meaningful chars that ARE still dangerous even with shell=False
        are only the ones that carry payload into control flow:
        backtick, $(), newline, null, semicolon, pipe.

    Returns:
        (is_safe, reason) — True if safe, False with reason if blocked.
    """
    # Strip ONLY exact benign stderr/null suppression tokens (never arbitrary >FILE;cmd)
    # and benign '|| true' / '&& true' suffixes when standalone tokens under shell=False.
    cleaned = re.sub(r"(^|\s)(?:2>/dev/null|1?>/dev/null|2>&1|1>&2|1>&1)(?=\s|$)", r"\1", command_text)
    cleaned = re.sub(r"(^|\s)(?:\|\|\s*true|&&\s*true)(?=\s|$)", r"\1", cleaned)
    for char in BLOCKED_METACHARACTERS:
        if char in cleaned:
            logger.warning(
                "metacharacter_blocked",
                command=command_text,
                char=char,
            )
            return False, f"Blocked shell metacharacter: {char}"

    return True, ""
def _normalize_abs_no_traversal(raw_path: str) -> tuple[bool, str, str]:
    """Validate absolute POSIX path has no '.', '..', or null bytes."""
    if not raw_path or "\x00" in raw_path or not raw_path.startswith("/"):
        return False, "", f"Path must be absolute: {raw_path}"
    segments = [seg for seg in raw_path.split("/") if seg != ""]
    if ".." in segments or "." in segments:
        return False, "", f"Path traversal ('..') is not allowed: {raw_path}"
    norm = "/" + "/".join(segments) if segments else "/"
    return True, norm, ""


def _is_under_app_subdir(raw_path: str) -> tuple[bool, str]:
    """Require strict absolute subpath inside /opt/logxal-apps/<app>/... without traversal."""
    ok, norm, reason = _normalize_abs_no_traversal(raw_path)
    if not ok:
        return False, f"Path traversal in deployment path: {raw_path}"
    if norm == "/opt/logxal-apps" or not norm.startswith("/opt/logxal-apps/"):
        return False, f"Path traversal outside /opt/logxal-apps/: {raw_path}"
    return True, ""


def _is_safe_certbot_args(cert_args: list[str]) -> tuple[bool, str]:
    """Strictly validate Certbot args using flag allowlists (certonly/delete/cert-exists)."""
    if not cert_args:
        return False, "Missing certbot action"
    action = cert_args[0]
    if action == "cert-exists":
        if len(cert_args) != 2:
            return False, "cert-exists requires exactly one domain argument"
        domain = cert_args[1]
        if (
            not re.match(
                r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$",
                domain,
            )
            or ".." in domain
        ):
            return False, f"Invalid domain for cert-exists: {domain}"
        return True, ""
    if action not in ("certonly", "delete"):
        return False, f"Unsupported certbot action: {action}"

    bool_flags = {
        "--nginx", "--standalone", "--webroot", "--non-interactive", "-n",
        "--agree-tos", "--force-renewal", "--quiet", "-q", "--keep-until-expiring",
        "--expand", "--no-eff-email",
    }
    has_target = False
    i = 1
    while i < len(cert_args):
        arg = cert_args[i]
        if "=" in arg:
            return False, f"Disallowed inline certbot flag syntax: {arg}"
        if arg in bool_flags:
            i += 1
            continue
        if arg in ("-d", "--cert-name"):
            if i + 1 >= len(cert_args):
                return False, f"Missing value for certbot flag {arg}"
            val = cert_args[i + 1]
            if not _DOMAIN_VAL_RE.match(val) or ".." in val:
                return False, f"Invalid domain/cert-name in certbot: {val}"
            has_target = True
            i += 2
            continue
        if arg in ("-m", "--email"):
            if i + 1 >= len(cert_args):
                return False, f"Missing value for certbot flag {arg}"
            val = cert_args[i + 1]
            if not _EMAIL_VAL_RE.match(val):
                return False, f"Invalid email in certbot: {val}"
            i += 2
            continue
        if arg in ("-w", "--webroot-path"):
            if i + 1 >= len(cert_args):
                return False, f"Missing value for certbot flag {arg}"
            val = cert_args[i + 1]
            ok, norm, _ = _normalize_abs_no_traversal(val)
            if not ok or not any(norm.startswith(p) for p in ("/var/www/", "/opt/logxal-apps/", "/opt/logxal-proxy/")):
                return False, f"Disallowed webroot path in certbot: {val}"
            i += 2
            continue
        return False, f"Disallowed hook or config flag in certbot/op_ssltls: {arg}"

    if not has_target:
        return False, "Certbot requires -d or --cert-name"
    return True, ""


def _is_safe_file_op_args(op: str, args: list[str]) -> tuple[bool, str]:
    """Validate flags, chmod modes, and strict path confinement for file wrappers."""
    allowed_flags_by_op = {
        "cp": {"-r", "-R", "-f", "-p", "-n", "-rf", "-fr", "--"},
        "mv": {"-f", "-n", "--"},
        "ln": {"-s", "-f", "-sf", "-fs", "--"},
        "rm": {"-f", "-r", "-R", "-rf", "-fr", "-d", "--"},
        "ls": {"-l", "-a", "-la", "-al", "-h", "-lh", "-lah", "-d", "--"},
        "chmod": {"--"},
    }
    allowed_flags = allowed_flags_by_op[op]
    positionals: list[str] = []
    flags: list[str] = []
    parsing_flags = True
    for arg in args:
        if parsing_flags and arg == "--":
            parsing_flags = False
            continue
        if parsing_flags and arg.startswith("-"):
            if arg not in allowed_flags:
                return False, f"Disallowed flag for {op}: {arg}"
            flags.append(arg)
        else:
            positionals.append(arg)

    if op == "chmod":
        if len(positionals) < 2:
            return False, "chmod requires mode and target path"
        mode = positionals[0]
        if mode not in ALLOWED_CHMOD_MODES:
            return False, f"Disallowed chmod mode '{mode}' (only 0600/0640/0644/0750/0755 allowed)"
        path_args = positionals[1:]
    else:
        path_args = positionals

    min_paths = 2 if op in ("cp", "mv", "ln") else 1
    if len(path_args) < min_paths:
        return False, f"{op} requires at least {min_paths} path argument(s)"

    is_recursive_cp = op == "cp" and any(f in ("-r", "-R", "-rf", "-fr") for f in flags)

    for idx, p in enumerate(path_args):
        ok, norm, reason = _normalize_abs_no_traversal(p)
        if not ok:
            return False, f"Path traversal in {op}: {reason}"

        allow_tmp_src = op == "cp" and idx == 0 and not is_recursive_cp
        if norm in ("/tmp", "/var/lib/logxal/tmp") or norm.startswith("/tmp/") or norm.startswith("/var/lib/logxal/tmp/"):  # nosec B108  # noqa: S108
            if allow_tmp_src and norm not in ("/tmp", "/var/lib/logxal/tmp"):  # nosec B108  # noqa: S108
                continue
            return False, f"Path outside allowed directories in {op}: {p}"

        if op == "ln" and not (
            norm.startswith("/etc/nginx/") or norm.startswith("/etc/caddy/") or norm.startswith("/opt/logxal-apps/")
        ):
            return False, f"Path outside allowed directories in ln: {p}"

        if norm in MANAGED_FILE_ROOTS:
            if op == "ls":
                continue
            return False, f"Exact root path '{p}' forbidden for {op}"

        if not any(norm.startswith(prefix) for prefix in MANAGED_FILE_PREFIXES):
            return False, f"Path outside allowed directories in {op}: {p}"

    return True, ""


def _is_safe_systemd_run(tokens: list[str]) -> tuple[bool, str]:
    """
    Strictly validates systemd-run commands to prevent arbitrary root execution.
    Ensures that systemd-run is only used with approved binaries and arguments.
    """
    idx = 0
    if not tokens:
        return False, "Empty command"
    if tokens[idx] == "sudo":
        idx += 1
    if idx >= len(tokens) or tokens[idx] not in ("/usr/bin/systemd-run", "/bin/systemd-run", "systemd-run"):
        return False, "Not a systemd-run command"
    idx += 1

    has_wait = False
    while idx < len(tokens) and tokens[idx].startswith("-"):
        flag = tokens[idx]
        if flag == "--wait":
            has_wait = True
        elif flag == "--collect":
            pass
        elif _SAFE_SYSTEMD_PROP_RE.match(flag):
            pass
        else:
            return False, f"Disallowed systemd-run flag: {flag}"
        idx += 1

    if not has_wait:
        return False, "systemd-run must include --wait flag"

    if idx >= len(tokens):
        return False, "Missing payload command in systemd-run"

    payload_cmd = tokens[idx:]
    sub_bin = payload_cmd[0]

    # 1. install-docker.sh script execution (exact 2 args)
    if sub_bin in ("/bin/bash", "/bin/sh") and payload_cmd == [sub_bin, "/opt/logxal/logxal-agent/install-docker.sh"]:
        return True, ""

    # 1b. audit.sh script execution (exact 2 args)
    if sub_bin in ("/bin/bash", "/bin/sh") and payload_cmd == [sub_bin, "/opt/logxal/logxal-agent/audit.sh"]:
        return True, ""

    # 2. Containerd / Docker daemon restart
    if sub_bin in ("/bin/sh", "/bin/bash") and len(payload_cmd) == 3 and payload_cmd[1] == "-c":
        if payload_cmd[2] in ("systemctl restart containerd", "systemctl restart docker"):
            return True, ""

    # 3. Nginx / Caddy reload or restart
    if sub_bin in ("/bin/systemctl", "/usr/bin/systemctl", "systemctl"):
        if len(payload_cmd) == 3 and payload_cmd[1] in ("reload", "restart") and payload_cmd[2] in ("nginx", "caddy"):
            return True, ""

    # 4. Nginx config syntax test
    if sub_bin in ("/usr/sbin/nginx", "/usr/bin/nginx") and payload_cmd[1:] == ["-t"]:
        return True, ""

    # 5. Certbot operations (strict flag allowlist)
    if sub_bin in ("/usr/bin/certbot", "certbot"):
        return _is_safe_certbot_args(payload_cmd[1:])
    if sub_bin in ("/usr/bin/env", "env") and len(payload_cmd) >= 2 and payload_cmd[1] == "certbot":
        return _is_safe_certbot_args(payload_cmd[2:])

    # 6. Port probe
    if sub_bin in ("ss", "/usr/bin/ss", "/bin/ss") and payload_cmd[1:] == ["-ltnp"]:
        return True, ""

    # 7. File operations (cp, mv, ln, rm, chmod, ls) strictly validated
    file_op_map = {
        "/bin/cp": "cp",
        "/bin/mv": "mv",
        "/bin/ln": "ln",
        "/bin/rm": "rm",
        "/bin/chmod": "chmod",
        "/bin/ls": "ls",
    }
    if sub_bin in file_op_map:
        return _is_safe_file_op_args(file_op_map[sub_bin], payload_cmd[1:])

    return False, f"Unauthorized systemd-run payload: {sub_bin}"


def _is_safe_curl(tokens: list[str]) -> tuple[bool, str]:
    """Validate curl commands using strict allowlist flags and single localhost HTTP/HTTPS URL."""
    bool_flags = {
        "-s", "--silent", "-S", "--show-error", "-f", "--fail",
        "-I", "--head", "--retry-connrefused", "--retry-all-errors",
        "--no-progress-meter",
    }
    numeric_flags = {
        "-m", "--max-time", "--connect-timeout",
        "--retry", "--retry-delay", "--retry-max-time",
    }
    bundled_re = re.compile(r"^-[sSfI]+$")

    url_count = 0
    i = 1
    while i < len(tokens):
        arg = tokens[i]
        if arg.startswith("-"):
            if "=" in arg:
                flag_name, flag_val = arg.split("=", 1)
                if flag_name in numeric_flags and _NUM_VAL_RE.match(flag_val):
                    i += 1
                    continue
                if flag_name in ("-o", "--output") and flag_val == "/dev/null":
                    i += 1
                    continue
                return False, f"Disallowed curl flag: {arg}"
            if arg in bool_flags or bundled_re.match(arg):
                i += 1
                continue
            if arg in numeric_flags:
                if i + 1 >= len(tokens) or not _NUM_VAL_RE.match(tokens[i + 1]):
                    return False, f"Invalid numeric value for curl flag: {arg}"
                i += 2
                continue
            if arg in ("-o", "--output"):
                if i + 1 >= len(tokens) or tokens[i + 1] != "/dev/null":
                    return False, f"Disallowed curl flag: {arg}"
                i += 2
                continue
            if arg in ("-w", "--write-out"):
                if i + 1 >= len(tokens):
                    return False, f"Missing value for curl flag: {arg}"
                val = tokens[i + 1]
                if not val or len(val) > 64 or val.startswith("@") or any(c.isspace() for c in val):
                    return False, f"Invalid write-out value for curl flag: {val}"
                i += 2
                continue
            return False, f"Disallowed curl flag: {arg}"

        # Non-flag token must be explicit localhost http(s) URL (no schemeless URLs)
        if "://" not in arg:
            return False, f"curl probe only allowed for explicit localhost URLs: {arg}"
        parsed = urlparse(arg)
        if parsed.scheme not in ("http", "https"):
            return False, f"Disallowed curl scheme: {parsed.scheme}"
        if parsed.username or parsed.password:
            return False, "Credentials in curl URL are not allowed"
        if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
            return False, f"curl probe only allowed for localhost: {arg}"
        url_count += 1
        i += 1

    if url_count == 0:
        return False, "curl probe requires an explicit localhost HTTP/HTTPS URL"
    if url_count > 1:
        return False, "curl probe accepts at most one localhost URL"
    return True, ""


def _is_safe_sudoers_op(tokens: list[str]) -> tuple[bool, str]:
    """Validates direct calls to sudoers-ops wrapper scripts."""
    idx = 0
    if tokens[idx] == "sudo":
        idx += 1
    if idx >= len(tokens):
        return False, "Empty wrapper command"
    wrapper_path = tokens[idx]
    script_name = _extract_anchored_sudoers_wrapper_name(wrapper_path)
    if not script_name:
        return False, f"Not a recognized sudoers-ops script: {wrapper_path}"
    allowed_wrappers = {
        "op_cp.sh", "op_mv.sh", "op_ln.sh", "op_rm.sh", "op_chmod.sh",
        "op_ls.sh", "op_nginx_test.sh", "op_nginx_reload.sh", "op_caddy_test.sh",
        "op_caddy_reload.sh", "op_nginx_restart.sh", "op_caddy_restart.sh", "op_ports.sh",
        "op_security_net.sh", "op_apache_test.sh",
        "op_ssltls.sh", "op_install_certbot.sh", "op_install_docker.sh",
        "op_docker_restart.sh", "op_docker_readonly.sh", "op_docker_deploy.sh",
        "op_backup_ops.sh", "op_uninstall_cleanup.sh",
        "op_systemctl_is_active.sh", "op_systemctl_restart.sh", "op_df.sh", "op_journalctl.sh",
        "op_ufw.sh", "op_contain_proc.sh", "op_swapfile.sh", "op_scoped_exec.sh",
    }
    if script_name not in allowed_wrappers:
        return False, f"Unknown sudoers-ops wrapper: {script_name}"

    args = tokens[idx + 1:]
    for a in args:
        if any(c in a for c in (";", "&", "|", "`", "$", ">", "<", "\n", "\r", "\x00")):
            return False, f"Forbidden metacharacter in wrapper argument: {a}"

    if script_name == "op_uninstall_cleanup.sh":
        if args:
            return False, "op_uninstall_cleanup accepts no arguments"
        return True, ""

    if script_name == "op_ssltls.sh":
        return _is_safe_certbot_args(args)

    if script_name == "op_docker_readonly.sh":
        if not args or args[0] not in ("--version", "info", "ps", "inspect", "port", "logs", "network"):
            return False, f"Disallowed op_docker_readonly subcommand: {args[0] if args else ''}"
        ro_sub = args[0]
        ro_rest = args[1:]
        if ro_sub == "ps":
            if ro_rest not in (
                [],
                ["--all"],
                ["-a"],
                ["--all", "--format", "{{json .}}"],
                ["-a", "--format", "{{.Ports}}"],
                ["-a", "--format", "{{.ID}}||{{.Names}}||{{.Image}}||{{.Status}}"],
                ["--format", "{{.ID}}||{{.Names}}||{{.Image}}||{{.Status}}"],
            ):
                return False, f"Disallowed op_docker_readonly ps arguments: {ro_rest}"
        elif ro_sub == "inspect":
            safe_ro_fmts = {
                "{{.Id}}",
                "{{.State.Running}}",
                "{{.State.Health.Status}}",
                "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
            }
            if (
                len(ro_rest) != 3
                or ro_rest[0] != "-f"
                or ro_rest[1] not in safe_ro_fmts
                or not re.match(r"^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$", ro_rest[2])
            ):
                return False, f"Invalid op_docker_readonly inspect arguments: {ro_rest}"
        return True, ""

    if script_name == "op_docker_deploy.sh":
        return _is_safe_docker_deploy_wrapper_args(args)

    if script_name == "op_backup_ops.sh":
        return _is_safe_backup_ops_wrapper_args(args)

    if script_name == "op_scoped_exec.sh":
        if not args:
            return False, "op_scoped_exec requires a target command"
        _scoped_unit_re = re.compile(r"^logxal-job-[a-f0-9-]{4,64}\.(scope|service)$")
        if args[0] == "--stop-unit":
            if len(args) != 2 or not _scoped_unit_re.match(args[1]):
                return False, f"Invalid --stop-unit argument for op_scoped_exec: {args[1:]}"
            return True, ""
        scoped_args = list(args)
        if scoped_args[0].startswith("--unit="):
            unit_name = scoped_args[0][len("--unit="):]
            if not _scoped_unit_re.match(unit_name):
                return False, f"Invalid --unit argument for op_scoped_exec: {unit_name}"
            scoped_args = scoped_args[1:]
        if not scoped_args:
            return False, "op_scoped_exec requires a target command"
        inner_bin = scoped_args[0]
        if inner_bin in _PYTHON_BINS:
            return _is_safe_backup_cmd(scoped_args)
        if inner_bin in _GIT_BINS or inner_bin in _RAILPACK_BINS:
            return _is_safe_deployment_cmd(scoped_args)
        if inner_bin in _DOCKER_BINS:
            return False, "Use op_docker_deploy.sh or op_docker_readonly.sh for docker operations"
        return False, f"Disallowed target binary for op_scoped_exec: {scoped_args[0]}"

    op_map = {
        "op_cp.sh": "cp",
        "op_mv.sh": "mv",
        "op_ln.sh": "ln",
        "op_rm.sh": "rm",
        "op_chmod.sh": "chmod",
        "op_ls.sh": "ls",
    }
    if script_name in op_map:
        return _is_safe_file_op_args(op_map[script_name], args)

    if script_name == "op_ufw.sh":
        if not args:
            return False, "op_ufw requires a subcommand"
        sub = args[0]
        if sub in ("status", "status-verbose", "enable", "default-deny", "default-allow-outgoing") and len(args) == 1:
            return True, ""
        if sub == "allow-port" and len(args) in (2, 3):
            port_s = args[1]
            proto = args[2] if len(args) == 3 else "tcp"
            if port_s.isdigit() and 1 <= int(port_s) <= 65535 and proto in ("tcp", "udp"):
                return True, ""
            return False, f"Invalid op_ufw allow-port args: {args}"
        if sub in ("deny-ip", "unblock-ip"):
            return False, "Containment firewall operations require structured containment dispatch"
        return False, f"Disallowed op_ufw args: {args}"

    if script_name == "op_contain_proc.sh":
        return False, "Process containment operations require structured containment dispatch"

    if script_name == "op_journalctl.sh":
        if not (1 <= len(args) <= 3):
            return False, "op_journalctl requires <unit> [lines] [priority]"
        if not _SYSTEMD_UNIT_RE.match(args[0]):
            return False, f"Invalid systemd unit name for op_journalctl: {args[0]}"
        if len(args) >= 2 and (not args[1].isdigit() or not (1 <= int(args[1]) <= 200)):
            return False, f"Invalid line count for op_journalctl (1..200): {args[1]}"
        if len(args) == 3 and args[2] not in ("err", "warning", "info"):
            return False, f"Invalid priority for op_journalctl: {args[2]}"
        return True, ""

    if script_name in (
        "op_nginx_test.sh", "op_apache_test.sh", "op_caddy_test.sh", "op_security_net.sh",
        "op_nginx_reload.sh", "op_nginx_restart.sh", "op_caddy_reload.sh", "op_caddy_restart.sh",
        "op_ports.sh", "op_install_certbot.sh", "op_install_docker.sh", "op_uninstall_cleanup.sh",
    ):
        if args:
            return False, f"{script_name} accepts no arguments"
        return True, ""

    if script_name == "op_df.sh":
        if len(args) > 1:
            return False, "op_df accepts at most 1 path argument"
        if len(args) == 1:
            target_p = args[0]
            if target_p not in ("/", "/var", "/var/log", "/opt/logxal-apps") and not target_p.startswith("/opt/logxal-apps/"):
                return False, f"op_df target path not permitted: {target_p}"
            if ".." in target_p.split("/"):
                return False, f"op_df path traversal rejected: {target_p}"
        return True, ""

    if script_name in ("op_systemctl_is_active.sh", "op_systemctl_restart.sh"):
        if len(args) != 1 or not _SYSTEMD_UNIT_RE.match(args[0]):
            return False, f"{script_name} requires a single valid systemd unit name"
        return True, ""

    if script_name == "op_docker_restart.sh":
        if len(args) != 1 or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$", args[0]):
            return False, "op_docker_restart requires a single valid container name or ID"
        return True, ""

    if script_name == "op_swapfile.sh":
        if len(args) != 1 or args[0] not in ("1G", "2G", "4G"):
            return False, "op_swapfile requires size argument in (1G, 2G, 4G)"
        return True, ""

    if script_name == "op_ssltls.sh":
        if not args:
            return False, "op_ssltls requires certbot subcommand arguments"
        return _is_safe_certbot_args(args)

    return False, f"Unrecognized or disallowed sudoers wrapper: {script_name}"


def _is_safe_docker_deploy_wrapper_args(args: list[str]) -> tuple[bool, str]:
    """Mirror `op_docker_deploy.sh` confinement checks at the agent whitelist layer."""
    if not args:
        return False, "op_docker_deploy requires docker subcommand arguments"
    _unit_re = re.compile(r"^logxal-job-[a-f0-9-]{4,64}\.(scope|service)$")
    sub_args = list(args)
    while sub_args and sub_args[0].startswith("--unit="):
        if not _unit_re.match(sub_args[0][len("--unit="):]):
            return False, f"Invalid --unit in op_docker_deploy: {sub_args[0]}"
        sub_args = sub_args[1:]
    if sub_args and sub_args[0] in _DOCKER_BINS:
        sub_args = sub_args[1:]
    while sub_args and sub_args[0].startswith("--unit="):
        if not _unit_re.match(sub_args[0][len("--unit="):]):
            return False, f"Invalid --unit in op_docker_deploy: {sub_args[0]}"
        sub_args = sub_args[1:]
    if not sub_args:
        return False, "Missing docker subcommand"
    allowed_subcmds = {
        "--version", "info", "ps", "inspect", "port", "logs", "network",
        "compose", "build", "buildx", "image", "builder", "container",
        "volume", "system", "run", "start", "stop", "restart", "rm", "rmi",
    }
    if sub_args[0] not in allowed_subcmds:
        return False, f"Disallowed docker subcommand: {sub_args[0]}"
    forbidden_exact = {
        "--privileged", "--pid", "--uts", "--ipc", "--userns",
        "--cap-add", "--security-opt", "--device", "--device-cgroup-rule",
        "--mount", "--output", "-o", "-h", "--host", "--context", "--config",
        "--volumes-from", "--cgroup-parent", "--sysctl", "--cgroupns=host",
        "--network=host", "--net=host", "--allow", "--ssh", "--iidfile",
        "--metadata-file", "--cache-to", "--allow-managed-proxy",
        "--label-file", "--cidfile", "--group-add", "--runtime", "--gpus", "--tmpfs",
    }
    allowed_compose_subcmds = {
        "up", "down", "build", "pull", "ps", "logs", "port", "config",
        "start", "stop", "restart", "rm", "version", "ls",
    }
    compose_global_value_flags = {
        "-f", "--file", "-p", "--project-name", "--env-file", "--project-directory",
        "--profile", "--ansi", "--progress", "--parallel",
    }
    compose_global_bool_flags = {"--compatibility", "--dry-run"}
    control_network_markers = ("logxal-proxy-ctrl", "proxy-ctrl", "socket-proxy")
    forbidden_prefixes = (
        "--privileged=", "--pid=", "--uts=", "--ipc=", "--userns=",
        "--cap-add=", "--security-opt=", "--device=", "--device-cgroup-rule=",
        "--mount=", "--output=", "-o=", "-h=", "--host=", "--context=", "--config=",
        "--volumes-from=", "--cgroup-parent=", "--sysctl=", "--network=container:",
        "--net=container:", "--allow=", "--ssh=", "--iidfile=",
        "--metadata-file=", "--cache-to=",
        "--label-file=", "--cidfile=", "--group-add=", "--runtime=", "--gpus=", "--tmpfs=",
    )
    nested_allowed = {
        "volume": {"prune", "ls", "inspect", "rm"},
        "container": {"prune", "ls", "inspect", "logs", "port", "start", "stop", "restart", "rm"},
        "builder": {"prune", "version", "ls"},
        "image": {"ls", "inspect", "prune", "rm"},
        "buildx": {"build", "version"},
        "network": {"create", "ls", "inspect", "rm", "prune"},
    }
    _allowed_tmp_prefixes = ("/var/lib/logxal/tmp/logxal_", "/tmp/logxal_", "/private/tmp/logxal_")  # noqa: S108  # nosec B108
    prev = ""
    compose_subcmd = ""
    nested_subcmd = ""
    has_inspect_format = False
    _allowed_inspect_formats = frozenset({
        "{{.Id}}",
        "{{.Name}}",
        "{{.State.Running}}",
        "{{.State.Status}}",
        "{{.State.Health.Status}}",
        "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
    })
    for idx, arg in enumerate(sub_args):
        low = arg.lower()
        prev_low = prev.lower()
        if (
            arg == "-H"
            or low in forbidden_exact
            or low.startswith(forbidden_prefixes)
            or "docker.sock" in low
            or (sub_args[0] == "network" and any(m in low for m in control_network_markers))
            or (low.startswith(("--network=", "--net=")) and any(m in low.split("=", 1)[1] for m in control_network_markers))
            or (prev_low in ("--network", "--net") and (low == "host" or low.startswith("container:") or any(m in low for m in control_network_markers)))
            or (prev_low == "--cgroupns" and low == "host")
        ):
            return False, f"Forbidden flag or subcommand in op_docker_deploy: {arg}"
        if sub_args[0] == "volume" and (
            low in ("-o", "--opt", "-d", "--driver") or low.startswith(("--opt=", "--driver=", "-o=", "-d="))
        ):
            return False, f"Forbidden docker volume driver/opt flag: {arg}"
        if low.startswith("--cache-from=") and any(m in low for m in ("type=local", "src=", "source=")):
            return False, f"Forbidden local --cache-from specification: {arg}"
        if prev_low == "--cache-from" and any(m in low for m in ("type=local", "src=", "source=")):
            return False, f"Forbidden local --cache-from specification: {prev} {arg}"
        if low in ("-f", "--format") and (sub_args[0] == "inspect" or (sub_args[0] == "container" and nested_subcmd == "inspect")):
            has_inspect_format = True
        elif low.startswith(("-f=", "--format=")) and (sub_args[0] == "inspect" or (sub_args[0] == "container" and nested_subcmd == "inspect")):
            has_inspect_format = True
            fmt_val = arg.split("=", 1)[1]
            if fmt_val not in _allowed_inspect_formats:
                return False, f"Disallowed container inspect format template: {arg}"
        elif prev_low in ("-f", "--format") and (sub_args[0] == "inspect" or (sub_args[0] == "container" and nested_subcmd == "inspect")):
            if arg not in _allowed_inspect_formats:
                return False, f"Disallowed container inspect format template: {arg}"
        if sub_args[0] in nested_allowed and idx > 0 and not nested_subcmd and not arg.startswith("-"):
            if low not in nested_allowed[sub_args[0]]:
                return False, f"Disallowed docker {sub_args[0]} subcommand: {arg}"
            nested_subcmd = low
        if sub_args[0] == "compose" and idx > 0 and not compose_subcmd:
            if prev not in compose_global_value_flags:
                if arg.startswith("-"):
                    flag_name = arg.split("=", 1)[0]
                    if (
                        flag_name not in compose_global_value_flags
                        and flag_name not in compose_global_bool_flags
                        and not (arg.startswith("-f") and not arg.startswith("--"))
                    ):
                        return False, f"Disallowed docker compose global flag: {arg}"
                else:
                    compose_subcmd = low
                    if compose_subcmd not in allowed_compose_subcmds:
                        return False, f"Disallowed docker compose subcommand: {arg}"
        if sub_args[0] == "compose" and compose_subcmd == "down":
            if low in ("-v", "--volumes", "--rmi") or low.startswith("--rmi="):
                return False, f"Destructive docker compose down flag forbidden: {arg}"
        secret_spec = arg if prev == "--secret" else (arg[len("--secret="):] if arg.startswith("--secret=") else "")
        if secret_spec:
            if ".." in secret_spec:
                return False, f"Traversal forbidden in BuildKit --secret: {arg}"
            for part in secret_spec.split(","):
                if part.startswith(("src=", "source=")):
                    src_p = part.split("=", 1)[1]
                    if not src_p.startswith(_allowed_tmp_prefixes):
                        return False, f"BuildKit --secret source outside isolated logxal temp dir forbidden: {src_p}"
        if prev == "--build-context" or arg.startswith("--build-context="):
            bc_raw = arg[len("--build-context="):] if arg.startswith("--build-context=") else arg
            if "=" in bc_raw:
                bc_src = bc_raw.split("=", 1)[1]
                if ".." in bc_src or (
                    bc_src.startswith("/")
                    and not (bc_src.startswith("/opt/logxal-apps/") or bc_src.startswith("/opt/logxal-proxy/"))
                ):
                    return False, f"--build-context path outside managed deployment roots forbidden: {bc_raw}"
        vol_spec = ""
        if prev in ("-v", "--volume"):
            vol_spec = arg
        elif arg.startswith("--volume="):
            vol_spec = arg[len("--volume="):]
        elif arg.startswith("-v="):
            vol_spec = arg[len("-v="):]
        elif arg.startswith("-v") and arg != "-v" and not arg.startswith("--"):
            vol_spec = arg[2:]
        if vol_spec:
            if ".." in vol_spec:
                return False, f"Traversal forbidden in volume spec: {arg}"
            host_part = vol_spec.split(":", 1)[0]
            if host_part.startswith("/") or host_part.startswith(".") or "/" in host_part:
                if not (host_part.startswith("/opt/logxal-apps/") or host_part == "/opt/logxal-proxy" or host_part.startswith("/opt/logxal-proxy/")):
                    return False, f"Host bind mount outside managed roots forbidden: {host_part}"
        if prev in ("-f", "--file", "--project-directory"):
            if ".." in arg or (arg.startswith("/") and not (arg.startswith("/opt/logxal-apps/") or arg.startswith("/opt/logxal-proxy/"))):
                return False, f"Path outside managed deployment roots forbidden: {arg}"
        elif arg.startswith(("-f=", "--file=", "--project-directory=")):
            val = arg.split("=", 1)[1]
            if ".." in val or (val.startswith("/") and not (val.startswith("/opt/logxal-apps/") or val.startswith("/opt/logxal-proxy/"))):
                return False, f"Path outside managed deployment roots forbidden: {val}"
        elif prev == "--env-file":
            if ".." in arg or (arg.startswith("/") and not (arg.startswith("/opt/logxal-apps/") or arg.startswith("/opt/logxal-proxy/") or arg.startswith(_allowed_tmp_prefixes))):
                return False, f"Env file path outside managed roots/temp forbidden: {arg}"
        elif arg.startswith("--env-file="):
            val = arg[len("--env-file="):]
            if ".." in val or (val.startswith("/") and not (val.startswith("/opt/logxal-apps/") or val.startswith("/opt/logxal-proxy/") or val.startswith(_allowed_tmp_prefixes))):
                return False, f"Env file path outside managed roots/temp forbidden: {val}"
        prev = arg
    if sub_args[0] in nested_allowed and not nested_subcmd:
        return False, f"docker {sub_args[0]} requires an explicit allowed nested subcommand"
    if (sub_args[0] == "inspect" or (sub_args[0] == "container" and nested_subcmd == "inspect")) and not has_inspect_format:
        return False, "docker inspect requires an explicit -f/--format template"
    if sub_args[0] == "run":
        has_rm = False
        has_detach = False
        net_none = False
        has_rw_app_mount = False
        run_image = ""
        expect_val = False
        run_prev = ""
        _val_flags = {
            "-p", "--publish", "-v", "--volume", "-e", "--env", "--env-file",
            "--name", "--network", "--net", "--restart", "-m", "--memory",
            "--cpus", "--pids-limit", "-l", "--label", "-w", "--workdir",
            "-u", "--user", "--entrypoint", "-h", "--hostname", "--log-driver",
            "--log-opt", "--ulimit", "--shm-size", "--add-host", "--platform",
            "--pull", "--stop-signal", "--stop-timeout", "--health-cmd",
            "--health-interval", "--health-timeout", "--health-retries",
        }
        _bool_flags = {
            "-i", "--interactive", "-t", "--tty", "--init", "--read-only",
            "--no-healthcheck", "--sig-proxy",
        }
        _eq_prefixes = tuple(f"{f}=" for f in _val_flags if f not in ("-v", "--volume"))
        for rarg in sub_args[1:]:
            rlow = rarg.lower()
            if expect_val:
                if run_prev in ("--network", "--net") and rlow == "none":
                    net_none = True
                elif run_prev in ("-v", "--volume"):
                    if "/opt/logxal-apps/" in rarg and not rarg.endswith(":ro") and ".logxal-build" not in rarg:
                        has_rw_app_mount = True
                expect_val = False
                run_prev = ""
                continue
            if rarg == "--rm":
                has_rm = True
            elif rarg in ("-d", "--detach"):
                has_detach = True
            elif rlow in ("--network=none", "--net=none"):
                net_none = True
            elif rarg.startswith(("-v=", "--volume=")):
                vval = rarg.split("=", 1)[1]
                if "/opt/logxal-apps/" in vval and not vval.endswith(":ro") and ".logxal-build" not in vval:
                    has_rw_app_mount = True
            elif rarg.startswith("-v") and rarg != "-v" and not rarg.startswith("--"):
                vval = rarg[2:]
                if "/opt/logxal-apps/" in vval and not vval.endswith(":ro") and ".logxal-build" not in vval:
                    has_rw_app_mount = True
            elif rarg in _val_flags:
                expect_val = True
                run_prev = rarg
            elif rarg in _bool_flags or rarg.startswith(_eq_prefixes):
                continue
            elif rarg.startswith("-"):
                return False, f"Disallowed or unrecognized docker run flag: {rarg}"
            else:
                run_image = rarg
                break
        if not has_rm and not has_detach:
            return False, "docker run requires either --rm or -d/--detach"
        if not run_image:
            return False, "docker run requires an explicit image argument"
        if not re.match(
            r"^(?:logxal/[a-z0-9][a-z0-9-]*(?::[A-Za-z0-9._-]+)?|logxal-[A-Za-z0-9._-]+(?::[A-Za-z0-9._-]+)?|(?:alpine|busybox|nginx|postgres|mysql|mariadb|mongo|redis|caddy)(?::[A-Za-z0-9._-]+)?|ghcr\.io/railwayapp/railpack(?::[A-Za-z0-9._-]+)?)$",
            run_image,
        ):
            return False, f"Disallowed docker run image: {run_image}"
        if not has_detach and has_rw_app_mount and not net_none:
            return False, "docker run mounting /opt/logxal-apps/* read-write requires --network=none or :ro mount"
    return True, ""


def _strip_trailing_benign_tokens(tokens: list[str]) -> list[str]:
    """Strip inert trailing stderr suppression and '|| true'/'&& true' tokens after meta checks."""
    out = list(tokens)
    while out:
        if len(out) >= 2 and out[-2] in ("||", "&&") and out[-1] == "true":
            out = out[:-2]
        elif out[-1] in _BENIGN_SUPPRESSION_TOKENS:
            out = out[:-1]
        else:
            break
    return out


_ALLOWED_BACKUP_OPS = frozenset({
    "dump-pg", "dump-mysql", "dump-sqlite", "dump-volume",
    "restore-pg", "restore-mysql", "restore-sqlite", "restore-volume",
})
_DOCKER_NET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _is_safe_backup_network(net: str) -> bool:
    low = (net or "").strip().lower()
    if not low or low == "host" or low.startswith("container:") or low == "logxal-proxy-ctrl" or "socket-proxy" in low:
        return False
    return bool(_DOCKER_NET_NAME_RE.match(net))


def _is_safe_backup_ops_wrapper_args(args: list[str]) -> tuple[bool, str]:
    """Mirror `op_backup_ops.sh` parameterized validation at the agent whitelist layer (AG-01)."""
    if not args:
        return False, "op_backup_ops requires a subcommand"
    sub = args[0]
    if sub not in _ALLOWED_BACKUP_OPS:
        return False, f"Disallowed op_backup_ops subcommand: {sub}"
    i = 1
    while i < len(args):
        flag = args[i]
        if flag not in ("--output", "--input", "--db-name", "--db-uri-file", "--target", "--network"):
            return False, f"Disallowed op_backup_ops option: {flag}"
        if i + 1 >= len(args):
            return False, f"Missing value for {flag}"
        val = args[i + 1]
        if flag in ("--output", "--input", "--db-uri-file"):
            ok, norm, _ = _normalize_abs_no_traversal(val)
            if not ok or not norm.startswith("/var/lib/logxal/backup-staging/logxal-"):
                return False, f"Path outside backup staging root forbidden: {val}"
        elif flag == "--db-name":
            if not _DB_NAME_RE.match(val):
                return False, f"Invalid database name: {val}"
        elif flag == "--network":
            if not _is_safe_backup_network(val):
                return False, f"Forbidden Docker network for backup/restore: {val}"
        elif flag == "--target":
            if val.startswith("/"):
                if not _is_safe_backup_host_path(val):
                    return False, f"Disallowed backup target path: {val}"
            elif not _DB_NAME_RE.match(val):
                return False, f"Invalid backup target name: {val}"
        i += 2
    return True, ""


def _is_safe_tmp_backup_path(raw_path: str) -> bool:
    ok, norm, _ = _normalize_abs_no_traversal(raw_path)
    return ok and (norm.startswith("/var/lib/logxal/backup-staging/logxal-") or norm.startswith("/tmp/logxal-"))  # noqa: S108  # nosec B108


def _is_safe_backup_host_path(raw_path: str) -> bool:
    """Validate non-tmp SQLite/Docker-volume paths while blocking system/secret files."""
    ok, norm, _ = _normalize_abs_no_traversal(raw_path)
    if not ok:
        return False
    lower = norm.lower()
    if any(lower == d or lower.startswith(d + "/") for d in _BACKUP_DENIED_PREFIXES):
        return False
    if "/.ssh/" in lower or lower.endswith("/.ssh"):
        return False
    base = os.path.basename(lower)
    if base in (".env", "config.env") or base.startswith(".env."):
        return False
    if any(marker in base for marker in _BACKUP_SENSITIVE_MARKERS):
        return False
    if any(base.endswith(ext) for ext in _BACKUP_SENSITIVE_EXTS):
        return False
    for prefix in _BACKUP_ALLOWED_HOST_PREFIXES:
        if norm.startswith(prefix) and norm != prefix.rstrip("/"):
            return True
    return False


def _is_safe_sql_backup_tokens(tokens: list[str], *, allow_db_uri_env: bool) -> bool:
    """Validate pg_dump, pg_restore, mysqldump, or mysql token arrays strictly."""
    if not tokens:
        return False
    cmd = tokens[0]

    def _valid_db_ref(val: str) -> bool:
        if allow_db_uri_env and val == "$DB_URI":
            return True
        return bool(_DB_NAME_RE.match(val)) and not val.startswith("-")

    if cmd == "pg_dump":
        i = 1
        seen_target = False
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("-Fc", "-Fp", "-Ft", "-Fd", "--no-owner", "--no-acl"):
                i += 1
            elif arg == "-f":
                if i + 1 >= len(tokens) or not _is_safe_tmp_backup_path(tokens[i + 1]):
                    return False
                i += 2
            elif arg.startswith("-"):
                return False
            else:
                if seen_target or not _valid_db_ref(arg):
                    return False
                seen_target = True
                i += 1
        return seen_target

    if cmd == "pg_restore":
        i = 1
        seen_db = False
        seen_file = False
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("--clean", "--if-exists", "--no-owner", "--no-acl", "-Fc"):
                i += 1
            elif arg == "-d":
                if i + 1 >= len(tokens) or seen_db or not _valid_db_ref(tokens[i + 1]):
                    return False
                seen_db = True
                i += 2
            elif arg.startswith("-"):
                return False
            else:
                if seen_file or not _is_safe_tmp_backup_path(arg):
                    return False
                seen_file = True
                i += 1
        return seen_db and seen_file

    if cmd == "mysqldump":
        i = 1
        seen_target = False
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("--single-transaction", "--routines", "--triggers"):
                i += 1
            elif arg == "-r":
                if i + 1 >= len(tokens) or not _is_safe_tmp_backup_path(tokens[i + 1]):
                    return False
                i += 2
            elif arg.startswith("-"):
                return False
            else:
                if seen_target or not _valid_db_ref(arg):
                    return False
                seen_target = True
                i += 1
        return seen_target

    if cmd == "mysql":
        if len(tokens) != 4 or tokens[2] != "<":
            return False
        return _valid_db_ref(tokens[1]) and _is_safe_tmp_backup_path(tokens[3])

    if cmd == "psql":
        i = 1
        seen_db = False
        seen_input = False
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("-v", "--set") and i + 1 < len(tokens) and tokens[i + 1] == "ON_ERROR_STOP=1":
                i += 2
            elif arg == "-d":
                if i + 1 >= len(tokens) or seen_db or not _valid_db_ref(tokens[i + 1]):
                    return False
                seen_db = True
                i += 2
            elif arg == "-f":
                if i + 1 >= len(tokens) or seen_input or not _is_safe_tmp_backup_path(tokens[i + 1]):
                    return False
                seen_input = True
                i += 2
            elif arg == "<":
                if i + 1 >= len(tokens) or seen_input or not _is_safe_tmp_backup_path(tokens[i + 1]):
                    return False
                seen_input = True
                i += 2
            elif arg.startswith("-"):
                return False
            else:
                if seen_db or not _valid_db_ref(arg):
                    return False
                seen_db = True
                i += 1
        return seen_db and seen_input

    return False


def _is_safe_dump_or_restore_inner_cmd(inner_cmd: str) -> bool:
    """Strictly validate --dump-cmd / --restore-cmd via shlex tokens (no container escapes or secret reads)."""
    if not inner_cmd or any(ch in inner_cmd for ch in (";", "&", "|", "`", "$(", ">", "\n", "\r", "\x00")):
        return False
    try:
        tokens = shlex.split(inner_cmd)
    except ValueError:
        return False
    if not tokens:
        return False

    cmd = tokens[0]
    if cmd in ("pg_dump", "pg_restore", "psql", "mysqldump", "mysql"):
        return _is_safe_sql_backup_tokens(tokens, allow_db_uri_env=False)

    if cmd == "cp":
        if len(tokens) != 3 or tokens[1].startswith("-") or tokens[2].startswith("-"):
            return False
        src, dst = tokens[1], tokens[2]
        return (_is_safe_backup_host_path(src) and _is_safe_tmp_backup_path(dst)) or (
            _is_safe_tmp_backup_path(src) and _is_safe_backup_host_path(dst)
        )

    if cmd == "tar":
        if len(tokens) == 4 and tokens[1] in ("czf", "-czf"):
            return _is_safe_tmp_backup_path(tokens[2]) and _is_safe_backup_host_path(tokens[3])
        if len(tokens) == 5 and tokens[1] in ("xzf", "-xzf") and tokens[3] == "-C":
            return _is_safe_tmp_backup_path(tokens[2]) and _is_safe_backup_host_path(tokens[4])
        return False

    # AG-01: Raw `docker run --rm -v /tmp:/tmp --network host ...` inner commands are
    # unconditionally removed; containerized DB/volume backup & restore must use `--op` -> op_backup_ops.sh.
    return False


def _is_safe_pm2_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Strictly validate pm2 start|restart|stop|logs commands against binary/flag smuggling."""
    if len(tokens) < 3:
        return False, "pm2 command requires a subcommand and target"
    sub = tokens[1]

    if sub == "start":
        i = 2
        positionals: list[str] = []
        while i < len(tokens):
            arg = tokens[i]
            if arg == "--" or arg.startswith("-"):
                if arg == "--name":
                    if i + 1 >= len(tokens) or not _PROJ_NAME_RE.match(tokens[i + 1]):
                        return False, "Invalid --name value for pm2 start"
                    i += 2
                elif arg.startswith("--name="):
                    if not _PROJ_NAME_RE.match(arg.split("=", 1)[1]):
                        return False, "Invalid --name value for pm2 start"
                    i += 1
                elif arg == "--cwd":
                    if i + 1 >= len(tokens):
                        return False, "Missing path for pm2 start --cwd"
                    ok_cwd, err_cwd = _is_under_app_subdir(tokens[i + 1])
                    if not ok_cwd:
                        return False, err_cwd
                    i += 2
                elif arg.startswith("--cwd="):
                    ok_cwd, err_cwd = _is_under_app_subdir(arg.split("=", 1)[1])
                    if not ok_cwd:
                        return False, err_cwd
                    i += 1
                else:
                    return False, f"Disallowed flag for pm2 start: {arg}"
            else:
                positionals.append(arg)
                i += 1
        if len(positionals) != 1:
            return False, "pm2 start requires a single script path under /opt/logxal-apps/"
        return _is_under_app_subdir(positionals[0])

    if sub in ("restart", "stop"):
        if len(tokens) != 3 or not _PROJ_NAME_RE.match(tokens[2]):
            return False, f"pm2 {sub} requires exact 3 tokens and valid project name"
        return True, ""

    if sub == "logs":
        i = 2
        positionals = []
        while i < len(tokens):
            arg = tokens[i]
            if arg == "--nostream":
                i += 1
            elif arg == "--lines":
                if i + 1 >= len(tokens) or not tokens[i + 1].isdigit():
                    return False, "Invalid --lines count for pm2 logs"
                line_count = int(tokens[i + 1])
                if not (1 <= line_count <= 200):
                    return False, f"Out-of-range --lines count for pm2 logs: {line_count}"
                i += 2
            elif arg.startswith("--lines="):
                line_val = arg.split("=", 1)[1]
                if not line_val.isdigit() or not (1 <= int(line_val) <= 200):
                    return False, f"Invalid --lines count for pm2 logs: {line_val}"
                i += 1
            elif arg.startswith("-"):
                return False, f"Disallowed flag for pm2 logs: {arg}"
            else:
                positionals.append(arg)
                i += 1
        if len(positionals) != 1 or not _PROJ_NAME_RE.match(positionals[0]):
            return False, "pm2 logs requires a valid project target"
        return True, ""

    return False, f"Disallowed pm2 subcommand: {sub}"


def _is_safe_sleep_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Validate bounded `sleep <1..60>` delays."""
    if len(tokens) != 2 or not tokens[1].isdigit():
        return False, "sleep requires integer seconds between 1 and 60"
    secs = int(tokens[1])
    if not (1 <= secs <= 60):
        return False, f"sleep duration out of allowed range (1..60): {secs}"
    return True, ""


def _is_safe_df_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Validate bounded `df` invocations (`-h`, `-PB1`, `-B1` and allowed root/app paths)."""
    if len(tokens) < 2 or tokens[0] != "df":
        return False, "Invalid df command"
    flags: list[str] = []
    paths: list[str] = []
    for arg in tokens[1:]:
        if arg.startswith("-"):
            if arg not in ("-h", "-PB1", "-B1"):
                return False, f"Disallowed df flag: {arg}"
            flags.append(arg)
        else:
            paths.append(arg)
    if not flags:
        return False, "df requires -h, -PB1, or -B1 flag"
    if len(paths) > 1:
        return False, "df accepts at most one target path"
    if not paths:
        if flags != ["-h"]:
            return False, "df without path only permits -h"
        return True, ""
    ok, norm, err = _normalize_abs_no_traversal(paths[0])
    if not ok:
        return False, err
    if norm in ("/", "/var", "/var/log", "/opt/logxal-apps") or norm.startswith("/opt/logxal-apps/"):
        return True, ""
    return False, f"Disallowed df target path: {paths[0]}"


def _is_safe_docker_image_inspect_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Validate `docker image inspect <valid_image_ref>` (exact 4 tokens, no flags)."""
    if len(tokens) != 4 or tokens[:3] != ["docker", "image", "inspect"]:
        return False, "docker image inspect requires exactly one image reference"
    ref = tokens[3]
    if ".." in ref or not _DOCKER_IMAGE_REF_RE.match(ref):
        return False, f"Invalid docker image reference: {ref}"
    return True, ""


def _is_safe_pkill_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Validate `pkill -TERM -f <docker compose...>` pattern."""
    if len(tokens) != 4 or tokens[:3] != ["pkill", "-TERM", "-f"]:
        return False, "pkill only allows `pkill -TERM -f <docker compose...>`"
    pattern = tokens[3]
    if not _PKILL_COMPOSE_PATTERN_RE.match(pattern):
        return False, f"Disallowed pkill pattern: {pattern}"
    for part in pattern.split():
        if part.startswith("/"):
            ok_p, err_p = _is_under_app_subdir(part)
            if not ok_p:
                return False, err_p
    return True, ""


def _is_safe_backup_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Validate backup/restore Python module invocations strictly against argv injection."""
    idx = 0
    if idx < len(tokens) and tokens[idx].startswith("DB_URI="):
        if any(c in tokens[idx] for c in (" ", "\n", "\r", "\x00")):
            return False, "Invalid DB_URI prefix"
        idx += 1
    if len(tokens) - idx < 3:
        return False, "Not a valid backup/restore command"
    py_bin, flag_m, mod_name = tokens[idx], tokens[idx + 1], tokens[idx + 2]
    if py_bin not in _PYTHON_BINS or flag_m != "-m":
        return False, "Backup/restore must invoke python3 -m executor.backup|restore without flags"
    if mod_name not in ("executor.backup", "executor.restore"):
        return False, f"Disallowed Python module: {mod_name}"
    allowed_backup_flags = {
        "--config-id", "--db-type", "--db-name", "--upload-url", "--download-url",
        "--encrypt-key", "--decrypt-key", "--backup-id", "--mode", "--target-db",
        "--db-uri", "--dump-cmd", "--restore-cmd", "--output-file",
        "--op", "--target", "--network",
    }
    i = idx + 3
    while i < len(tokens):
        arg = tokens[i]
        if arg.startswith("-"):
            if arg not in allowed_backup_flags:
                return False, f"Disallowed backup/restore flag: {arg}"
            if i + 1 >= len(tokens):
                return False, f"Missing value for {arg}"
            val = tokens[i + 1]
            if "\x00" in val or "\n" in val:
                return False, f"Unsafe value for {arg}"
            if arg in ("--dump-cmd", "--restore-cmd") and not _is_safe_dump_or_restore_inner_cmd(val):
                return False, f"Disallowed inner command for {arg}"
            if arg == "--op":
                expected_prefix = "dump-" if mod_name == "executor.backup" else "restore-"
                if val not in _ALLOWED_BACKUP_OPS or not val.startswith(expected_prefix):
                    return False, f"Disallowed backup/restore op: {val}"
            if arg == "--target":
                if val.startswith("/"):
                    if not _is_safe_backup_host_path(val):
                        return False, f"Disallowed backup/restore target path: {val}"
                elif not _DB_NAME_RE.match(val):
                    return False, f"Invalid backup/restore target: {val}"
            if arg == "--network" and not _is_safe_backup_network(val):
                return False, f"Disallowed backup/restore network: {val}"
            if arg == "--output-file":
                if not _is_safe_tmp_backup_path(val):
                    return False, f"Invalid backup/restore output path: {val}"
            i += 2
        else:
            return False, f"Unexpected positional arg in backup/restore: {arg}"
    return True, ""


def _is_safe_deployment_cmd(tokens: list[str]) -> tuple[bool, str]:
    """Strict tokenized validator for git/compose/pm2/find/head deployment commands."""
    if not tokens:
        return False, "Empty command"

    for tok in tokens:
        if tok == ".." or ".." in tok.split("/"):
            return False, f"Path traversal in deployment command: {tok}"

    cmd = tokens[0]
    if cmd == "docker" and len(tokens) >= 2 and tokens[1] == "compose":
        i = 2
        has_valid_f = False
        subcmd: str | None = None
        allowed_subcmds = {"up", "down", "build", "ps", "logs", "stop", "restart", "version", "config"}
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("-f", "--file", "--env-file", "--project-directory"):
                if i + 1 >= len(tokens):
                    return False, f"Missing path for {arg}"
                ok, err = _is_under_app_subdir(tokens[i + 1])
                if not ok:
                    return False, err
                if arg in ("-f", "--file"):
                    has_valid_f = True
                i += 2
                continue
            if arg.startswith(("-f=", "--file=", "--env-file=", "--project-directory=")):
                flag_val = arg.split("=", 1)[1]
                ok, err = _is_under_app_subdir(flag_val)
                if not ok:
                    return False, err
                if arg.startswith(("-f=", "--file=")):
                    has_valid_f = True
                i += 1
                continue
            if arg == "-p" or arg == "--project-name":
                if i + 1 >= len(tokens) or not _PROJ_NAME_RE.match(tokens[i + 1]):
                    return False, f"Invalid compose project name: {tokens[i + 1] if i + 1 < len(tokens) else ''}"
                i += 2
                continue
            if arg.startswith(("-p=", "--project-name=")):
                pname = arg.split("=", 1)[1]
                if not _PROJ_NAME_RE.match(pname):
                    return False, f"Invalid compose project name: {pname}"
                i += 1
                continue
            if arg.startswith("/"):
                ok, err = _is_under_app_subdir(arg)
                if not ok:
                    return False, err
            if not arg.startswith("-") and subcmd is None:
                if arg not in allowed_subcmds:
                    return False, f"Disallowed docker compose subcommand: {arg}"
                subcmd = arg
            elif subcmd == "down" and (arg in ("-v", "--volumes", "--rmi") or arg.startswith("--rmi=")):
                return False, f"Destructive docker compose down flag forbidden: {arg}"
            i += 1
        wrap_ok, wrap_err = _is_safe_docker_deploy_wrapper_args(tokens[1:])
        if not wrap_ok:
            return False, wrap_err
        if subcmd in ("version", "down", "ps", "logs", "stop", "restart") or has_valid_f:
            return True, ""
        return False, "docker compose requires -f path under /opt/logxal-apps/"

    if cmd == "git" and len(tokens) >= 2 and tokens[1] == "clone":
        i = 2
        positionals: list[str] = []
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("-b", "--branch", "--depth"):
                if i + 1 >= len(tokens) or tokens[i + 1].startswith("-"):
                    return False, f"Invalid argument for git clone {arg}"
                i += 2
                continue
            if arg == "--single-branch":
                i += 1
                continue
            if arg.startswith("-"):
                return False, f"Disallowed git clone flag: {arg}"
            positionals.append(arg)
            i += 1
        if len(positionals) != 2:
            return False, "git clone requires <repo_url> and <target_dir>"
        repo_url, target_dir = positionals
        parsed = urlparse(repo_url)
        if parsed.scheme != "https" or not parsed.netloc:
            return False, f"git clone only accepts https:// repository URLs: {repo_url}"
        return _is_under_app_subdir(target_dir)

    if cmd == "git" and len(tokens) >= 4 and tokens[1] == "-C":
        ok, err = _is_under_app_subdir(tokens[2])
        if not ok:
            return False, err
        subcmd = tokens[3]
        _git_flag_allowlist: dict[str, frozenset[str]] = {
            "pull": frozenset({"--ff-only", "--no-rebase", "--rebase", "--prune", "--quiet", "-q", "--tags", "--force", "-f", "--depth"}),
            "fetch": frozenset({"--all", "--prune", "--tags", "--quiet", "-q", "--force", "-f", "--depth", "--no-tags"}),
            "checkout": frozenset({"-f", "--force", "-B", "-b", "--quiet", "-q", "--"}),
            "rev-list": frozenset({"--count", "--max-count", "-n", "--all", "--reverse"}),
            "rev-parse": frozenset({"--short", "--abbrev-ref", "--verify", "--quiet", "-q", "HEAD"}),
            "status": frozenset({"--short", "-s", "--porcelain", "--branch", "-b"}),
            "log": frozenset({"-n", "--max-count", "--oneline", "--no-merges", "--pretty", "--format", "--stat", "-1", "-5", "-10", "-20"}),
        }
        if subcmd not in _git_flag_allowlist:
            return False, f"Disallowed git subcommand: {subcmd}"
        allowed_flags = _git_flag_allowlist[subcmd]
        for arg in tokens[4:]:
            if arg.startswith("-"):
                flag_head = arg.split("=", 1)[0]
                if flag_head not in allowed_flags:
                    return False, f"Disallowed git flag for {subcmd}: {arg}"
                if "=" in arg:
                    eq_val = arg.split("=", 1)[1]
                    if eq_val.startswith("/"):
                        ok_p, err_p = _is_under_app_subdir(eq_val)
                        if not ok_p:
                            return False, err_p
                continue
            if "://" in arg or arg.startswith("git@"):
                parsed_remote = urlparse(arg)
                if parsed_remote.scheme != "https" or not parsed_remote.netloc:
                    return False, f"git {subcmd} only accepts https:// remote URLs: {arg}"
            if arg.startswith("/"):
                ok_p, err_p = _is_under_app_subdir(arg)
                if not ok_p:
                    return False, err_p
        return True, ""

    if cmd == "pm2":
        return _is_safe_pm2_cmd(tokens)

    if cmd == "ls" and len(tokens) >= 2:
        has_app_path = False
        for arg in tokens[1:]:
            if arg.startswith("-"):
                if arg not in ("-l", "-a", "-la", "-al", "-h", "-1"):
                    return False, f"Disallowed ls flag: {arg}"
                continue
            ok_p, err_p = _is_under_app_subdir(arg)
            if not ok_p:
                return False, err_p
            has_app_path = True
        return (True, "") if has_app_path else (False, "ls requires path under /opt/logxal-apps/")

    if cmd == "rm" and len(tokens) == 3 and tokens[1] == "-rf":
        return _is_under_app_subdir(tokens[2])

    if cmd == "head" and len(tokens) >= 2:
        i = 1
        targets: list[str] = []
        while i < len(tokens):
            arg = tokens[i]
            if arg in ("-c", "-n"):
                if i + 1 >= len(tokens) or not tokens[i + 1].isdigit():
                    return False, f"Invalid count for head {arg}"
                i += 2
                continue
            if re.match(r"^-[cn]\d+$", arg):
                i += 1
                continue
            if arg.startswith("-"):
                return False, f"Disallowed head flag: {arg}"
            targets.append(arg)
            i += 1
        if len(targets) != 1:
            return False, "head requires single target file under /opt/logxal-apps/"
        ok_sub, sub_err = _is_under_app_subdir(targets[0])
        if not ok_sub:
            return False, sub_err
        if is_sensitive_log_path_denied(targets[0]):
            return False, f"Sensitive file read denied: {targets[0]}"
        if os.path.islink(targets[0]):
            return False, f"Symlink target not permitted for head: {targets[0]}"
        try:
            real_head = os.path.realpath(targets[0])
            ok_real, real_err = _is_under_app_subdir(real_head)
            if not ok_real:
                return False, real_err
            if is_sensitive_log_path_denied(real_head):
                return False, f"Sensitive file read denied: {targets[0]}"
        except OSError:
            return False, f"Unresolvable path for head: {targets[0]}"
        return True, ""

    if cmd == "find" and len(tokens) >= 2:
        ok_root, err_root = _is_under_app_subdir(tokens[1])
        if not ok_root:
            return False, err_root
        forbidden_find_flags = {
            "-exec", "-execdir", "-ok", "-okdir", "-delete",
            "-fls", "-fprint", "-fprintf", "-fprint0",
        }
        for arg in tokens[2:]:
            if arg.lower() in forbidden_find_flags or any(arg.lower().startswith(f + "=") for f in forbidden_find_flags):
                return False, f"Disallowed find predicate: {arg}"
            if arg.startswith("/"):
                return False, f"Extra path not permitted in find: {arg}"
        return True, ""

    return False, ""


_VALID_CONFIG_WHITELIST_PREFIXES = frozenset({
    "docker restart",
    "sudo docker restart",
})


def is_valid_config_whitelist_entry(entry_text: str) -> tuple[bool, str]:
    """Validate a backend-synced `command_whitelist` entry without spurious prefix warnings.

    Accepts static/parameterized commands valid for direct execution as well as approved
    parameterized prefixes (such as `"docker restart"` for `docker restart <container>`),
    while preserving strict execution-time container argument checks in `is_command_whitelisted`.
    """
    if not isinstance(entry_text, str) or not entry_text.strip():
        return False, "Empty command"
    cleaned = entry_text.strip()
    safe, reason = is_command_safe(cleaned)
    if not safe:
        return False, reason
    if cleaned in _VALID_CONFIG_WHITELIST_PREFIXES:
        return True, ""
    return is_command_whitelisted(cleaned, [cleaned])


def is_command_whitelisted(
    command_text: str,
    whitelist: list[str],
) -> tuple[bool, str]:
    """
    Validate a command against the whitelist.

    The check matches the base command (before arguments) against the whitelist.
    For example, "systemctl restart nginx" matches "systemctl restart nginx"
    in the whitelist.

    Returns:
        (is_whitelisted, reason) — True if allowed, False with reason if rejected.
    """
    # First: metacharacter check (takes priority)
    safe, reason = is_command_safe(command_text)
    if not safe:
        return False, reason

    # Tokenize command for AST/argument inspection
    try:
        tokens = shlex.split(command_text)
    except ValueError as e:
        return False, f"Invalid command quoting: {e}"

    if not tokens:
        return False, "Empty command"

    # Strip only inert trailing redirection/boolean suffix tokens after metachar check
    eval_tokens = _strip_trailing_benign_tokens(tokens)
    if not eval_tokens:
        return False, "Empty command"

    # Strict token-level inspection for systemd-run commands
    if (len(eval_tokens) >= 2 and eval_tokens[0] == "sudo" and eval_tokens[1] in ("/usr/bin/systemd-run", "/bin/systemd-run", "systemd-run")) or (
        eval_tokens[0] in ("/usr/bin/systemd-run", "/bin/systemd-run", "systemd-run")
    ):
        return _is_safe_systemd_run(eval_tokens)

    # Strict token-level inspection for sudoers-ops wrapper scripts
    if (
        len(eval_tokens) >= 2
        and eval_tokens[0] == "sudo"
        and bool(_extract_anchored_sudoers_wrapper_name(eval_tokens[1]))
    ) or (
        eval_tokens and bool(_extract_anchored_sudoers_wrapper_name(eval_tokens[0]))
    ):
        return _is_safe_sudoers_op(eval_tokens)

    # Strict tokenized flag validation for audit.sh and harden.sh
    _script_idx = 0
    if eval_tokens[_script_idx] == "sudo":
        _script_idx += 1
    if _script_idx < len(eval_tokens) and eval_tokens[_script_idx] in ("/bin/bash", "/bin/sh"):
        _script_idx += 1
    if _script_idx < len(eval_tokens) and eval_tokens[_script_idx] == "/opt/logxal/logxal-agent/audit.sh":
        _allowed_audit_flags = {"--security-only", "--json", "--quiet", "-q", "--exit-code"}
        for _a in eval_tokens[_script_idx + 1:]:
            if _a not in _allowed_audit_flags:
                return False, f"Disallowed flag for audit.sh: {_a}"
        return True, ""
    if _script_idx < len(eval_tokens) and eval_tokens[_script_idx] == "/opt/logxal/logxal-agent/harden.sh":
        _allowed_harden_bools = {"--enable-ufw", "--create-swap", "--install-fail2ban", "--enable-unattended-upgrades"}
        _preserve_ports_re = re.compile(r"^[0-9]{1,5}(?:,[0-9]{1,5}){0,19}$")
        _hi = _script_idx + 1
        while _hi < len(eval_tokens):
            _arg = eval_tokens[_hi]
            if _arg in _allowed_harden_bools:
                _hi += 1
            elif _arg == "--ssh-port":
                if _hi + 1 >= len(eval_tokens) or not eval_tokens[_hi + 1].isdigit():
                    return False, "Invalid --ssh-port value for harden.sh"
                _port_num = int(eval_tokens[_hi + 1])
                if _port_num < 1 or _port_num > 65535:
                    return False, f"Out-of-range --ssh-port value for harden.sh: {_port_num}"
                _hi += 2
            elif _arg == "--preserve-ports" or _arg.startswith("--preserve-ports="):
                if _arg == "--preserve-ports":
                    if _hi + 1 >= len(eval_tokens):
                        return False, "Missing value for --preserve-ports in harden.sh"
                    _pval = eval_tokens[_hi + 1]
                    _hi += 2
                else:
                    _pval = _arg.split("=", 1)[1]
                    _hi += 1
                if not _preserve_ports_re.fullmatch(_pval):
                    return False, f"Invalid --preserve-ports value for harden.sh: {_pval}"
                for _ptok in _pval.split(","):
                    _pnum = int(_ptok)
                    if _pnum < 1 or _pnum > 65535:
                        return False, f"Out-of-range port in --preserve-ports: {_pnum}"
            else:
                return False, f"Disallowed flag for harden.sh: {_arg}"
        return True, ""

    # Strict inspection for curl probes (restrict to localhost)
    if eval_tokens[0] == "curl":
        safe_curl, curl_reason = _is_safe_curl(eval_tokens)
        if not safe_curl:
            return False, curl_reason
        return True, ""

    # Strict exact-match commands (no prefix matching / arbitrary trailing flags)
    if command_text in EXACT_SAFE_COMMANDS or tuple(eval_tokens) in _EXACT_SAFE_TOKEN_TUPLES:
        return True, ""

    # Strict tokenized parameterized validators replacing legacy prefix entries
    if eval_tokens[0] == "sleep":
        return _is_safe_sleep_cmd(eval_tokens)
    if eval_tokens[0] == "df":
        return _is_safe_df_cmd(eval_tokens)
    if len(eval_tokens) >= 3 and eval_tokens[:3] == ["docker", "image", "inspect"]:
        return _is_safe_docker_image_inspect_cmd(eval_tokens)
    if eval_tokens[0] == "pkill":
        return _is_safe_pkill_cmd(eval_tokens)

    # Strict tokenized validation for deployment commands (git, docker compose, pm2, ls, rm -rf, head, find)
    if (
        eval_tokens[:2] in (["docker", "compose"], ["git", "clone"], ["git", "-C"], ["rm", "-rf"])
        or eval_tokens[0] in ("pm2", "ls", "head", "find")
    ):
        dep_ok, dep_reason = _is_safe_deployment_cmd(eval_tokens)
        if dep_ok:
            return True, ""
        if dep_reason:
            return False, dep_reason

    # Strict validation for backups and restores (forbids python3 -c RCE)
    if eval_tokens[0].startswith("DB_URI=") or (
        len(eval_tokens) >= 2 and eval_tokens[0] in _PYTHON_BINS
    ):
        bk_ok, bk_reason = _is_safe_backup_cmd(eval_tokens)
        if bk_ok:
            return True, ""
        if bk_reason:
            return False, bk_reason

    # Strict tokenized validation for `sudo ufw ...` firewall rules (prevents arbitrary ufw allow args)
    if (
        len(eval_tokens) >= 2
        and eval_tokens[0] == "sudo"
        and eval_tokens[1] in ("/usr/sbin/ufw", "/usr/bin/ufw", "ufw")
    ) or eval_tokens[0] in ("/usr/sbin/ufw", "/usr/bin/ufw", "ufw"):
        raw_ufw = eval_tokens[1:] if eval_tokens[0] == "sudo" else eval_tokens
        ufw_tokens = ["ufw", *raw_ufw[1:]]
        ufw_ok, ufw_reason = _is_safe_ufw_cmd(ufw_tokens)
        if ufw_ok:
            return True, ""
        return False, ufw_reason

    # Strict static operational commands (F-02: remote `whitelist` parameter may narrow allowed
    # systemd units/log paths, NEVER grant new binaries or arbitrary command prefixes).
    op_ok, op_reason = _is_safe_static_operational_cmd(eval_tokens, whitelist=whitelist)
    if op_ok:
        return True, ""
    if op_reason:
        return False, op_reason

    logger.warning(
        "command_not_whitelisted",
        command=command_text,
        whitelist_size=len(whitelist),
    )
    return False, f"Command not in whitelist: {command_text}"


def _is_safe_ufw_cmd(ufw_tokens: list[str]) -> tuple[bool, str]:
    """Validate strict UFW subcommands (`status`, `enable`, `default-deny`, bounded `allow <port>/<proto>`)."""
    if ufw_tokens in (
        ["ufw", "status"],
        ["ufw", "status", "verbose"],
        ["ufw", "--force", "enable"],
        ["ufw", "default", "deny", "incoming"],
        ["ufw", "default", "allow", "outgoing"],
    ):
        return True, ""
    if len(ufw_tokens) == 3 and ufw_tokens[0] == "ufw" and ufw_tokens[1] == "allow":
        target = ufw_tokens[2]
        if "/" in target:
            parts = target.split("/", 1)
            port_s, proto = parts[0], parts[1]
            if proto not in ("tcp", "udp"):
                return False, f"Invalid UFW protocol: {proto}"
        else:
            port_s = target
        if not port_s.isdigit():
            return False, f"Invalid UFW port: {port_s}"
        port_n = int(port_s)
        if port_n < 1 or port_n > 65535:
            return False, f"Out-of-range UFW port: {port_n}"
        return True, ""
    return False, f"Disallowed UFW command: {' '.join(ufw_tokens)}"


def _is_safe_static_operational_cmd(
    tokens: list[str],
    *,
    whitelist: list[str] | None = None,
) -> tuple[bool, str]:
    """Immutable agent-side operational command allowlist covering monitoring, restarts, and bounded logs."""
    idx = 1 if (len(tokens) >= 2 and tokens[0] == "sudo") else 0
    sub = tokens[idx:]
    if not sub:
        return False, "Empty command"

    # Exact safe fixed commands
    if sub in (
        ["df", "-h"],
        ["free", "-m"],
        ["ps", "aux"],
        ["du", "-sh", "/var/log"],
        ["nginx", "-t"],
        ["apachectl", "configtest"],
        ["apache2ctl", "configtest"],
        ["httpd", "-t"],
        ["caddy", "reload", "--config", "/etc/caddy/Caddyfile"],
        ["certbot", "renew", "--nginx"],
        ["certbot", "renew"],
        ["pm2", "restart", "all"],
        ["logxal-uninstall"],
        ["logxal-rescan"],
    ):
        return True, ""

    # Systemd service restarts, reloads & read-only is-active checks
    cmd_bin = sub[0]
    if cmd_bin in _SYSTEMCTL_BINS and len(sub) == 3 and sub[1] in ("restart", "reload", "is-active"):
        unit = sub[2]
        if not _SYSTEMD_UNIT_RE.match(unit):
            return False, f"Invalid systemd unit name: {unit}"
        if sub[1] == "is-active" or unit in _STATIC_ALLOWED_SYSTEMD_UNITS:
            return True, ""
        # Also allow explicitly configured service units if server whitelist carries an exact unit command
        wl_units = set()
        for t in (whitelist or ()):
            if not isinstance(t, str):
                continue
            cleaned = t[5:].strip() if t.startswith("sudo ") else t.strip()
            parts = cleaned.split()
            if len(parts) == 3 and parts[0] in _SYSTEMCTL_BINS and parts[1] in ("restart", "reload"):
                wl_units.add(parts[2])
        if unit in wl_units and _SYSTEMD_UNIT_RE.match(unit):
            return True, ""
        return False, f"Disallowed systemd unit for {sub[1]}: {unit}"

    # Read-only systemd status inspection: systemctl status <unit> --no-pager
    if cmd_bin in _SYSTEMCTL_BINS and len(sub) == 4 and sub[1] == "status" and sub[3] == "--no-pager":
        unit = sub[2]
        if not _SYSTEMD_UNIT_RE.match(unit):
            return False, f"Invalid systemd unit name for status: {unit}"
        return True, ""

    # Bounded journalctl inspection: journalctl -n <1..200> -u <unit>
    if cmd_bin in _JOURNALCTL_BINS and len(sub) == 5 and sub[1] == "-n" and sub[3] == "-u":
        if not sub[2].isdigit() or not (1 <= int(sub[2]) <= 200):
            return False, f"Invalid journalctl line count: {sub[2]}"
        if not _SYSTEMD_UNIT_RE.match(sub[4]):
            return False, f"Invalid journalctl unit name: {sub[4]}"
        return True, ""

    # Confined container restart: docker restart <container>
    if cmd_bin in _DOCKER_BINS and len(sub) == 3 and sub[1] == "restart":
        if _PROJ_NAME_RE.match(sub[2]):
            return True, ""
        return False, f"Invalid container name for docker restart: {sub[2]}"

    # Bounded, symlink-safe log tail: tail -n <1..200> <allowed_log_path>
    if cmd_bin in _TAIL_BINS and len(sub) == 4 and sub[1] == "-n":
        if not sub[2].isdigit() or not (1 <= int(sub[2]) <= 200):
            return False, f"Invalid tail line count: {sub[2]}"
        watched_hints = []
        for item in whitelist or ():
            if isinstance(item, str) and item.startswith("tail "):
                parts = item.split()
                if parts:
                    watched_hints.append(parts[-1])
        ok_path, _norm, path_reason = normalize_and_validate_log_path(
            sub[3],
            watched_hints,
            require_watched_membership=False,
        )
        if not ok_path:
            return False, path_reason
        return True, ""

    return False, ""


def _is_allowed_deployment_path(path_text: str) -> bool:
    try:
        path = PurePosixPath(path_text)
    except Exception:
        return False

    if not path.is_absolute():
        return True

    normalized_parts: list[str] = []
    for part in path.parts[1:]:
        if part in ("", "."):
            continue
        if part == "..":
            return False
        normalized_parts.append(part)

    normalized = PurePosixPath("/") / PurePosixPath(*normalized_parts)
    return normalized == DEPLOYMENT_ROOT or str(normalized).startswith(f"{DEPLOYMENT_ROOT}/")
