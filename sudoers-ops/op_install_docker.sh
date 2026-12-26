#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Docker Engine Prerequisite Installation
# Confinement: Fixed systemd-run unit invocation with zero caller arguments
# ==============================================================================
set -euo pipefail

# Ignore any caller arguments to prevent injection
exec /usr/bin/systemd-run \
    --wait \
    --collect \
    --property=Type=oneshot \
    --property=RuntimeMaxSec=600s \
    --property=TimeoutStopSec=60s \
    --property=KillMode=mixed \
    /bin/bash /opt/logxal/logxal-agent/install-docker.sh
