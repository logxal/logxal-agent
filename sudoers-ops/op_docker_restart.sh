#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: docker restart
# Confinement: Strict container name regex validation
# ==============================================================================
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "Error: Usage: op_docker_restart.sh <container_name_or_id>" >&2
    exit 1
fi

CONTAINER="$1"
# Docker container names and hex IDs: alphanumeric, dash, dot, underscore, 1-64 chars
if [[ ! "$CONTAINER" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ ]]; then
    echo "Error: Invalid container name or ID format: $CONTAINER" >&2
    exit 1
fi

exec /usr/bin/docker restart "$CONTAINER"
