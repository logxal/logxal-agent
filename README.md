# Logxal Agent

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Lightweight, auditable, open-source Python monitoring and safe server-recovery daemon for unmanaged Linux VPS infrastructure.

## Design Guarantees

- **Outbound-Only TLS / WSS:** Opens no listening ports on your server. Communicates strictly outbound over HTTPS/WSS to your Logxal control plane.
- **`~50–85 MB` Steady-State RAM Footprint & Systemd Watchdog:** Runs inside a hardened `systemd` cgroup (`Type=notify`, `WatchdogSec=60s` via native `$NOTIFY_SOCKET` datagrams in `utils/systemd_notify.py`, `MemoryHigh=128M`, `MemoryMax=192M`, `MemorySwapMax=0`, `CPUQuota=30%`, `TasksMax=48`, `OOMScoreAdjust=-500`) with `/opt/logxal/logxal-agent` owned strictly by `root:root`. Application builds and compose deploys run via `op_docker_deploy.sh` (`Type=oneshot` PID-1 mount-namespace escape outside `ProtectSystem=strict`), while `git`, `railpack`, and `backup`/`restore` execute inside isolated `op_scoped_exec.sh` transient scopes (failing closed if isolation is unavailable).
- **Strictly `shell=False` & Whitelisted Execution:** Every remote command is validated against a strict metacharacter blocker and token-level allowlist (`executor/whitelist.py`) using a minimal `SAFE_ENV` (`TMPDIR=/var/lib/logxal/tmp`). Privileged host actions run exclusively through **31** zero-wildcard root-owned wrapper scripts in `sudoers-ops/` resolving system binaries dynamically across `/usr/bin` and `/bin` (including Compose YAML validation via `_validate_compose.py`, Certbot issuance & `cert-exists` verification in `op_ssltls.sh`, typed `op_backup_ops.sh` with streaming `LXBKv2` AES-256-GCM encryption, root-owned `/etc/logxal/service_allowlist.json`, `op_contain_proc.sh`, `op_security_net.sh`, `op_apache_test.sh`, and `op_uninstall_cleanup.sh`). Docker operations never run via `op_scoped_exec.sh`; they route exclusively through `op_docker_deploy.sh` or `op_docker_readonly.sh` (`op_docker_readonly.sh` queries `/var/run/docker.sock` directly over `AF_UNIX` for `--version` / `info` to stay inside the `128M/192M` cgroup budget).
- **Fail-Closed Supply Chain & Safe Upgrades:** `install.sh` sends the install token via `X-Install-Token` header, HMAC-signs `POST /agent/security-audit` requests (matching `uninstall.sh`'s HMAC-signed `POST /agent/uninstall`), exits fail-closed on `apt-get` Python provisioning errors, safely escapes `LOGXAL_SERVER_NAME`, and installs from hash-verified `requirements.lock`; both `install.sh` and `update.sh` verify SHA-256 checksums and Ed25519 release signatures against `/etc/logxal/release-public.key`, while `update.sh` also enforces a monotonic semver floor (anti-downgrade), `flock` locking, atomic swap, automatic `ROLLBACK_DIR` rollback (including `venv` re-sync of rolled-back `requirements.lock` on `pip`/import/`visudo` failure), non-recursive top-level `/opt/logxal-apps` ownership (`0755`, preserving container UIDs on customer data), and fail-closed `visudo -c` validation. Token rotations persist to `/var/lib/logxal/token.env` under `ProtectSystem=strict`, and `uninstall.sh` checks `/var/lib/logxal/token.env` before `/etc/logxal/config.env`.
- **`ProtectSystem=strict` Disk & Service Health Accuracy:** Under `ProtectSystem=strict`, Linux remounts `/` and secondary volumes read-only in the service VFS namespace; `collectors/system.py` inspects `/proc/self/mountinfo` superblock flags so secondary volumes stay monitored and `read_only: True` fires only on kernel superblock read-only remounts. `collectors/stack_health.py` probes Docker-published PostgreSQL with `-h 127.0.0.1`, skips host-socket probes for Docker-only containers and internal `docker_compose_service` ports, escalates Apache `EROFS`/permission-denied checks via `op_apache_test.sh`, checks multi-domain HTTPS TLS certificates with distinct SNI hosts, avoids false `systemctl is-active ufw` fallbacks, treats Redis `-NOAUTH`/`-WRONGPASS` as reachable, and discovers existing PM2 `rpc.sock` daemons without spawning rogue PM2 processes. Failed pre-journal command rejections are durably spooled to SQLite (`pending_command_results`) on transient outages.
- **Privacy & Unprivileged Telemetry Boundaries (`SecurityRuntimeMonitor`):** Local regex PII scrubbing strips credentials before logs leave the host. Because the daemon runs unprivileged as `logxal` (without `CAP_DAC_READ_SEARCH` or `CAP_SYS_PTRACE`), `SecurityRuntimeMonitor` cannot inspect root/other-user `/proc/<pid>/exe`, socket PID ownership when hidden by kernel `hidepid` / unprivileged `net_connections` (`pid=None`), or `0600` root files (`/root/.ssh/authorized_keys`, root crontabs). Instead of failing silently, `SecurityRuntimeMonitor.get_coverage_status()` tracks per-detector visibility (`full`, `degraded_permissions`, `unavailable`), reports `security_coverage` in heartbeats, and falls back to bounded journald reads (`op_journalctl.sh` for `ssh`/`sshd`) when `/var/log/auth.log` or `/var/log/secure` is absent or unreadable.
- **Supported Environments & Runtime Compatibility:** Systemd-based Linux distributions (**Ubuntu 20.04/22.04/24.04**, **Debian 11/12**, **RHEL/Rocky/AlmaLinux 8/9**) on `x86_64` and `arm64`. Python **3.10+** compatibility across agent modules and collectors (`Python 3.11+` required at daemon runtime for `asyncio.TaskGroup` in `agent.py`; `install.sh` automatically provisions Python 3.11 when absent).

## Architecture Overview

```text
Linux VPS (logxal-agent, user: logxal, root:root code dir, Type=notify, MemoryMax=192M)
  ├── collectors/   -> Host hardware inventory, psutil telemetry, inotify/polling log sieve, service discovery
  ├── reporters/    -> /agent/hello startup handshake, 120s heartbeat, batched metrics, offloaded SQLite spool
  ├── utils/        -> Non-blocking async WebSocket client, native $NOTIFY_SOCKET watchdog, streaming LXBKv2 crypto
  ├── executor/     -> shell=False runner, streaming build logs, deploy_runner (Railpack + Caddy Docker Proxy)
  └── sudoers-ops/  -> 31 zero-wildcard root-owned op_*.sh wrappers + _safe_fs.py + _validate_compose.py
```

## Exact Permissions

- **Unprivileged Daemon (`logxal`):** The Python agent runs as a dedicated unprivileged `logxal` user inside a hardened `systemd` sandbox (`ProtectSystem=strict`, `MemoryMax=192M`, `CPUQuota=30%`, `TasksMax=48`). It cannot read arbitrary root files or open listening ports.
- **31 Fixed Root-Owned Wrappers (`sudoers-ops/`):** Privileged actions (service config checks, reloads, UFW rules, Compose deploys, backup dumps, bounded `journalctl` reads, clean uninstall) run exclusively through 31 zero-wildcard, root-owned `op_*.sh` scripts validated by `executor/whitelist.py` (`shell=False`).

## Data Collected & Sent

- **Sent (outbound HTTPS/WSS only):** CPU, RAM, swap, disk, load, uptime, listening ports, discovered service names, scrubbed error/incident log snippets (secrets & credentials stripped locally before send), and coverage visibility status (`security_coverage`).
- **Never Accessed or Uploaded:** Application source trees outside managed deploy roots, customer database rows, private SSH keys, `/etc/shadow`, browser data, or unscoped root files (`/root/.ssh/authorized_keys`, root crontabs).

## Host Files Created / Modified

- `/opt/logxal/logxal-agent` — root-owned (`root:root`) agent code & virtual environment
- `/etc/logxal` — `config.env`, `release-public.key`, and root-owned `service_allowlist.json`
- `/var/lib/logxal` — SQLite spool DB, rotated `token.env`, and temporary backup staging
- `/etc/systemd/system/logxal-agent.service` — hardened systemd unit
- `/etc/sudoers.d/logxal` — zero-wildcard allowlist referencing only `/opt/logxal/logxal-agent/sudoers-ops/op_*.sh`

## Quick Install

Generate a single-use install token in your Logxal dashboard (`Connect a Server`) and run the command on your Linux server:

```bash
curl -fsSL https://api.logxal.com/install.sh | sudo bash -s -- \
  --token=<YOUR_SINGLE_USE_TOKEN> \
  --backend=https://api.logxal.com \
  --release-repo=logxal/logxal-agent \
  --server-name=prod-web-1
```

## Verify Your Release

Every tagged release on `https://github.com/logxal/logxal-agent/releases` includes `logxal-agent-vX.Y.Z.tar.gz`, `.sha256`, `.sig`, `audit.sh`, `audit.sh.sha256`, `SHA256SUMS`, and `release-public.key`.

```bash
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS

# 2. Verify Ed25519 signature against the committed release public key
python3 - <<'PYEOF'
import binascii, sys
from cryptography.hazmat.primitives import serialization
pub = serialization.load_pem_public_key(open("release-public.key", "rb").read().strip())
sig = binascii.unhexlify(open("logxal-agent-vX.Y.Z.tar.gz.sig", "rb").read().strip())
pub.verify(sig, open("logxal-agent-vX.Y.Z.tar.gz", "rb").read())
print("Ed25519 signature verified")
PYEOF

# 3. Verify SLSA build provenance with GitHub CLI
gh attestation verify logxal-agent-vX.Y.Z.tar.gz --repo logxal/logxal-agent
```

## Verify & Inspect Running Agent

```bash
sudo systemctl status logxal-agent
sudo journalctl -u logxal-agent -n 50 --no-pager
sudo systemctl show logxal-agent -p MemoryCurrent,MemoryMax,CPUQuotaPerSecUSec
```

## Clean 1-Command Uninstall

Removes the systemd service, sudoers file, agent code, config, and local spool cleanly:

```bash
sudo /opt/logxal/logxal-agent/uninstall.sh
```

## Local Development & Testing

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest tests/ -q
ruff check .
bandit -r . -x tests
```

## Read-Only Mirror, Security Reporting & License

- This repository is a **read-only public mirror** of `logxal-agent/` (plus `audit.sh`), maintained by `@itszain-dev` under the **`logxal`** GitHub organization.
- **Report vulnerabilities privately** via [GitHub Security Advisories](https://github.com/logxal/logxal-agent/security/advisories/new) or email `security@logxal.com` — please do not open public issues for security bugs.
- Security architecture and threat model: see [SECURITY.md](SECURITY.md).
- Licensed under the [MIT License](LICENSE).
