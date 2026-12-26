"""
logxal Agent — Port Monitoring

Checks TCP port reachability with correct distinction between:
- open: connection established
- closed: connection refused (nothing listening)
- filtered: timeout (firewall blocking)
- error: any other failure
"""

from __future__ import annotations

import socket

from utils.logger import get_logger

logger = get_logger("collectors.ports")

_PROC_NET_TCP_PATHS = ("/proc/net/tcp", "/proc/net/tcp6")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_local_port_listening_proc(port: int) -> bool:
    """Passively check Linux kernel TCP LISTEN state via /proc/net/tcp{,6}.

    Avoids opening/dropping a raw TCP connection on loopback ports such as SSH (22),
    which otherwise causes sshd to emit ``kex_exchange_identification`` noise every tick.
    Returns False when /proc/net/tcp* is unavailable so callers fall back to socket probing.
    """
    target_hex = f"{int(port):04X}"
    for path in _PROC_NET_TCP_PATHS:
        try:
            with open(path, "r", encoding="ascii", errors="ignore") as fh:
                next(fh, None)  # skip header row
                for line in fh:
                    fields = line.split()
                    if len(fields) < 4:
                        continue
                    # Column 1: local_address (ADDR:HEX_PORT), Column 3: st ('0A' == TCP_LISTEN)
                    if fields[3].upper() != "0A":
                        continue
                    local_addr = fields[1]
                    if ":" not in local_addr:
                        continue
                    if local_addr.rsplit(":", 1)[-1].upper() == target_hex:
                        return True
        except OSError:
            continue
    return False


def check_port(host: str, port: int, timeout: float = 2.0) -> dict:
    """
    Check TCP reachability of a single port.

    When `host` is `"127.0.0.1"` and IPv4 returns ConnectionRefusedError, falls back
    to probing IPv6 loopback `::1` so IPv6-only services do not falsely trigger port_down.
    For loopback SSH (port 22), inspects kernel LISTEN sockets passively first to avoid
    generating sshd ``kex_exchange_identification`` reset errors every check cycle.

    Args:
        host: hostname or IP to connect to (usually "127.0.0.1" for local)
        port: TCP port number
        timeout: connection timeout in seconds

    Returns:
        Dict with "port" and "status" keys.
        Status is one of: "open", "closed", "filtered", "error"
    """
    if host in _LOOPBACK_HOSTS and _is_local_port_listening_proc(int(port)):
        return {"port": port, "status": "open"}

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "status": "open"}
    except socket.timeout:
        return {"port": port, "status": "filtered"}
    except ConnectionRefusedError:
        if host == "127.0.0.1":
            try:
                with socket.create_connection(("::1", port), timeout=timeout):
                    return {"port": port, "status": "open"}
            except OSError:
                pass
        return {"port": port, "status": "closed"}
    except OSError:
        return {"port": port, "status": "error"}


def check_ports(ports: list[int], host: str = "127.0.0.1", timeout: float = 2.0) -> list[dict]:
    """
    Check a list of ports and return incidents for any that are down.

    Returns:
        List of incident dicts for ports that are closed, filtered, or errored.
    """
    incidents: list[dict] = []

    for port in ports:
        result = check_port(host, port, timeout=timeout)

        if result["status"] != "open":
            status = result["status"]
            if status == "closed":
                desc = f"Port {port} is closed — nothing is listening"
            elif status == "filtered":
                desc = f"Port {port} is filtered — connection timed out (firewall?)"
            else:
                desc = f"Port {port} is unreachable — error during connection"

            incidents.append({
                "type": "port_down",
                "port": port,
                "severity": "critical",
                "description": desc,
            })
            logger.warning("port_down_detected", port=port, status=status)

    return incidents
