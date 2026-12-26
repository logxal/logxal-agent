#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: apachectl configtest / httpd -t
# ==============================================================================
set -euo pipefail

if [[ $# -gt 0 ]]; then
    echo "Error: op_apache_test.sh does not accept arguments" >&2
    exit 2
fi

# Escape logxal-agent.service's ProtectSystem=strict mount namespace so Apache
# config test can inspect host log/TLS paths without false RO errors.
if [[ -z "${LOGXAL_IN_SCOPE:-}" && "$(id -u)" -eq 0 ]] && command -v systemd-run >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    if grep -q "logxal-agent\.service" /proc/self/cgroup 2>/dev/null; then
        SELF_PATH="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
        exec systemd-run \
            --wait --collect --pipe --quiet \
            --property=Type=oneshot \
            --property=StandardInput=null \
            --property=MemoryMax=64M --property=TasksMax=16 \
            --property=TimeoutStartSec=15s --property=TimeoutStopSec=10s \
            --property=KillMode=control-group \
            --setenv=LOGXAL_IN_SCOPE=1 \
            -- /bin/bash "$SELF_PATH" </dev/null
    fi
fi

if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_APACHE_BIN:-}" && -x "${LOGXAL_TEST_APACHE_BIN}" ]]; then
    APACHE_BIN="${LOGXAL_TEST_APACHE_BIN}"
    if [[ "$(basename "$APACHE_BIN")" == "httpd" ]]; then
        exec "$APACHE_BIN" -t
    fi
    exec "$APACHE_BIN" configtest
fi

for bin in /usr/sbin/apachectl /usr/bin/apachectl apachectl /usr/sbin/apache2ctl /usr/bin/apache2ctl apache2ctl; do
    if command -v "$bin" >/dev/null 2>&1; then
        exec "$bin" configtest
    fi
done

for bin in /usr/sbin/httpd /usr/bin/httpd httpd; do
    if command -v "$bin" >/dev/null 2>&1; then
        exec "$bin" -t
    fi
done

echo "Error: Apache binary (apachectl/apache2ctl/httpd) not found" >&2
exit 127
