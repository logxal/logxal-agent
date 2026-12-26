"""
logxal Agent — System Metrics Collector

Collects CPU, RAM, disk, swap, load average, and network I/O using psutil.
Called every 60 seconds by the metrics reporter loop.

Performance note: cpu_percent(interval=1) blocks for 1 second.
This is intentional — the non-blocking form (interval=None) returns 0.0
on the first call and is unreliable.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Optional

import psutil

from utils.logger import get_logger

logger = get_logger("collectors.system")

# Initialize non-blocking CPU sampling baseline
try:
    psutil.cpu_percent(interval=None)
except Exception:
    pass


# Filesystems and mountpoints that are read-only, virtual, or ephemeral and must
# never trigger false 100% disk_high alerts (e.g. Ubuntu /snap/* squashfs mounts).
_IGNORED_DISK_FSTYPES = frozenset({
    "squashfs",
    "tmpfs",
    "devtmpfs",
    "overlay",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "devpts",
    "mqueue",
    "autofs",
    "fuse.lxcfs",
    "nsfs",
    "tracefs",
    "debugfs",
    "securityfs",
    "pstore",
    "iso9660",
    "udf",
    "cramfs",
    "romfs",
    "erofs",
})
_IGNORED_MOUNT_PREFIXES = (
    "/snap/",
    "/run/snapd/",
    "/var/lib/docker/overlay2/",
    "/boot/efi",
)

_MOUNTINFO_PATH = "/proc/self/mountinfo"


def _unescape_mountinfo_path(raw: str) -> str:
    """Decode Linux proc mountinfo octal escapes such as \\040 (space)."""
    if "\\" not in raw:
        return raw
    for oct_code, ch in (("\\040", " "), ("\\011", "\t"), ("\\012", "\n"), ("\\134", "\\")):
        raw = raw.replace(oct_code, ch)
    return raw


def _read_superblock_ro_map(mountinfo_path: Optional[str] = None) -> Optional[dict[str, bool]]:
    """Parse `/proc/self/mountinfo` into `{mountpoint: superblock_is_ro}`.

    Returns `None` when `/proc/self/mountinfo` is unavailable (e.g. non-Linux hosts),
    allowing callers to distinguish systemd VFS `ProtectSystem=strict` read-only mounts
    from true kernel superblock `ro` remounts on Linux.
    """
    target_path = mountinfo_path or _MOUNTINFO_PATH
    try:
        with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return None

    sb_ro: dict[str, bool] = {}
    for line in lines:
        fields = line.strip().split(" ")
        if len(fields) < 10:
            continue
        try:
            sep_idx = fields.index("-")
        except ValueError:
            continue
        if sep_idx < 6 or len(fields) <= sep_idx + 3:
            continue
        mountpoint = _unescape_mountinfo_path(fields[4])
        super_opts = fields[sep_idx + 3].split(",")
        sb_ro[mountpoint] = "ro" in super_opts
    return sb_ro


def _is_ignored_disk_partition(
    part,
    superblock_ro_map: Optional[dict[str, bool]] = None,
) -> bool:
    mount = str(getattr(part, "mountpoint", "") or "")
    fstype = str(getattr(part, "fstype", "") or "").lower()
    opts = str(getattr(part, "opts", "") or "")
    if fstype in _IGNORED_DISK_FSTYPES:
        return True
    if any(mount == p.rstrip("/") or mount.startswith(p) for p in _IGNORED_MOUNT_PREFIXES):
        return True
    if superblock_ro_map is not None:
        # On Linux with /proc/self/mountinfo, NEVER drop a partition solely due to
        # systemd ProtectSystem=strict VFS `ro`. Real read-only filesystems are filtered
        # by _IGNORED_DISK_FSTYPES, while ext4/xfs/btrfs superblock `ro` stays visible
        # so read-only remounts on `/` or secondary data volumes surface to operators.
        return False
    if opts and "ro" in opts.split(",") and mount != "/":
        return True
    return False


def collect_metrics() -> dict:
    """
    Collect a complete system metrics snapshot.

    Returns a dict matching the backend /agent/metrics payload spec.
    Uses non-blocking CPU sampling across the sampling cycle.
    """
    try:
        # Non-blocking CPU sample (calculates usage since last check)
        cpu_pct = psutil.cpu_percent(interval=None)
        if cpu_pct == 0.0:
            # Fallback for initial startup tick
            cpu_pct = psutil.cpu_percent(interval=0.1)

        # RAM
        mem = psutil.virtual_memory()
        ram_pct = mem.percent

        # Swap
        swap = psutil.swap_memory()
        swap_pct = swap.percent

        # Disk — one entry per non-virtual mounted partition
        disk_info = []
        inodes_by_mount: dict[str, float] = {}
        superblock_ro_map = _read_superblock_ro_map()
        for part in psutil.disk_partitions(all=False):
            if _is_ignored_disk_partition(part, superblock_ro_map=superblock_ro_map):
                continue
            try:
                usage = psutil.disk_usage(part.mountpoint)
                if getattr(usage, "total", 1) == 0:
                    continue
                opts = str(getattr(part, "opts", "") or "")
                disk_entry = {
                    "mountpoint": part.mountpoint,
                    "pct": usage.percent,
                    "free_gb": round(usage.free / (1024 ** 3), 2),
                }
                if superblock_ro_map is not None and part.mountpoint in superblock_ro_map:
                    is_ro = bool(superblock_ro_map[part.mountpoint])
                else:
                    is_ro = bool(opts and "ro" in opts.split(","))
                if is_ro:
                    disk_entry["read_only"] = True
                if hasattr(os, "statvfs"):
                    try:
                        vfs = os.statvfs(part.mountpoint)
                        if vfs.f_files and vfs.f_files > 0:
                            used_inodes = max(0, vfs.f_files - vfs.f_favail)
                            inodes_by_mount[part.mountpoint] = round((used_inodes / vfs.f_files) * 100.0, 2)
                    except OSError:
                        pass
                disk_info.append(disk_entry)
            except (PermissionError, OSError):
                # Skip partitions we can't access or stale/ephemeral mounts (FUSE, NFS, overlay)
                continue

        # Load average
        load_1, load_5, load_15 = os.getloadavg()

        # Kernel OOM kill counter from /proc/vmstat (works on rsyslog-free Ubuntu 24.04 / Debian 12)
        oom_kills_total: Optional[int] = None
        try:
            with open("/proc/vmstat", "r", encoding="ascii", errors="ignore") as vfh:
                for vline in vfh:
                    if vline.startswith("oom_kill "):
                        oom_kills_total = int(vline.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            oom_kills_total = None

        # Network I/O (cumulative counters since boot; may be None in restricted containers)
        net = psutil.net_io_counters()
        net_in_bytes = net.bytes_recv if net is not None else 0
        net_out_bytes = net.bytes_sent if net is not None else 0

        metrics = {
            "cpu_pct": cpu_pct,
            "ram_pct": ram_pct,
            "swap_pct": swap_pct,
            "disk": disk_info,
            "load_avg_1": round(load_1, 2),
            "load_avg_5": round(load_5, 2),
            "load_avg_15": round(load_15, 2),
            "net_in_bytes": net_in_bytes,
            "net_out_bytes": net_out_bytes,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        if oom_kills_total is not None:
            metrics["oom_kills_total"] = oom_kills_total
        if inodes_by_mount:
            metrics["inodes_by_mount"] = inodes_by_mount

        logger.debug(
            "metrics_collected",
            cpu=cpu_pct,
            ram=ram_pct,
            swap=swap_pct,
            disks=len(disk_info),
        )

        return metrics

    except Exception as e:
        logger.error("metrics_collection_failed", error=str(e))
        raise


def get_cpu_count() -> int:
    """Get the number of logical CPU cores (used for load average thresholds)."""
    return psutil.cpu_count(logical=True) or 1


def _is_containerized_pid(pid: Optional[int]) -> bool:
    """Return True if /proc/<pid>/cgroup shows the process runs inside a container."""
    if not pid:
        return False
    cgroup_path = f"/proc/{pid}/cgroup"
    try:
        with open(cgroup_path, "r", encoding="utf-8", errors="ignore") as fh:
            cg = fh.read().lower()
        return any(tok in cg for tok in ("docker", "containerd", "kubepods", "lxc", "/system.slice/docker-"))
    except OSError:
        return False


def _detect_reverse_proxy() -> str:
    """Lightweight (< 2ms, zero subprocess fork) reverse proxy detection."""
    if os.path.isfile("/opt/logxal-proxy/docker-compose.yml"):
        return "caddy_docker"

    proc_names: set[str] = set()
    try:
        for proc in psutil.process_iter(["pid", "name"]):
            name = (proc.info.get("name") or "").lower()
            if name in ("caddy", "nginx") and not _is_containerized_pid(proc.info.get("pid")):
                proc_names.add(name)
    except Exception:
        pass

    if "caddy" in proc_names:
        return "caddy_host"
    if "nginx" in proc_names:
        return "nginx_host"
    if os.path.isfile("/run/caddy.pid") or os.path.isfile("/run/caddy/caddy.pid"):
        return "caddy_host"
    if os.path.isfile("/run/nginx.pid"):
        return "nginx_host"
    return "none"


def collect_host_inventory() -> dict:
    """Collect lightweight host hardware inventory (< 2ms, zero subprocess forks).

    Piggybacked onto POST /agent/hello and POST /agent/heartbeat so zero extra
    steady-state HTTP requests are added.
    """
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    disk = psutil.disk_usage("/")

    return {
        "total_ram_mb": int(mem.total // (1024 * 1024)),
        "available_ram_mb": int(mem.available // (1024 * 1024)),
        "swap_total_mb": int(swap.total // (1024 * 1024)),
        "cpu_cores": get_cpu_count(),
        "disk_total_gb": round(disk.total / (1024 ** 3), 2),
        "disk_free_gb": round(disk.free / (1024 ** 3), 2),
        "detected_proxy": _detect_reverse_proxy(),
    }
