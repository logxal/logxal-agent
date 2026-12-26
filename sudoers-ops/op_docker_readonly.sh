#!/usr/bin/env bash
# ==============================================================================
# Logxal Sudoers Operation: Read-Only Docker Telemetry Inspection
# Security invariant: permits ONLY read-only Docker queries (`ps`, `info`,
# `inspect`, `port`, `logs --tail`, `network ls`). NEVER permits `run`,
# `exec`, `cp`, `rm`, `build`, or socket mutations.
# ==============================================================================
set -euo pipefail

_docker_sock_path() {
    if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_DOCKER_SOCK:-}" && -S "${LOGXAL_TEST_DOCKER_SOCK}" ]]; then
        echo "${LOGXAL_TEST_DOCKER_SOCK}"
        return 0
    elif [[ -S "/var/run/docker.sock" ]]; then
        echo "/var/run/docker.sock"
        return 0
    elif [[ -S "/run/docker.sock" ]]; then
        echo "/run/docker.sock"
        return 0
    fi
    return 1
}

_unix_docker_query() {
    local endpoint="$1"
    local sock
    sock="$(_docker_sock_path)" || return 1

    local curl_bin="/usr/bin/curl"
    [[ -x "$curl_bin" ]] || curl_bin="$(command -v curl || true)"
    if [[ -n "$curl_bin" && -x "$curl_bin" ]]; then
        "$curl_bin" -sf --max-time 3 --unix-socket "$sock" "http://localhost${endpoint}" 2>/dev/null
        return $?
    fi

    local py_bin="/opt/logxal/logxal-agent/venv/bin/python3"
    [[ -x "$py_bin" ]] || py_bin="$(command -v python3 || true)"
    if [[ -n "$py_bin" && -x "$py_bin" ]]; then
        "$py_bin" -c 'import socket,sys
s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(3.0);s.connect(sys.argv[1])
s.sendall(f"GET {sys.argv[2]} HTTP/1.0\r\nHost: localhost\r\n\r\n".encode())
chunks=[]
while True:
 d=s.recv(4096)
 if not d: break
 chunks.append(d)
raw=b"".join(chunks).decode("utf-8","replace")
hdr,_,body=raw.partition("\r\n\r\n")
parts=hdr.splitlines()[0].split() if hdr else []
if len(parts) < 2 or not parts[1].startswith("2"): sys.exit(1)
sys.stdout.write(body)' "$sock" "$endpoint" 2>/dev/null
        return $?
    fi
    return 1
}

exec_docker() {
    local docker_bin="/usr/bin/docker"
    if [[ "$(id -u)" -ne 0 && -n "${LOGXAL_TEST_DOCKER_BIN:-}" && -x "${LOGXAL_TEST_DOCKER_BIN}" ]]; then
        docker_bin="${LOGXAL_TEST_DOCKER_BIN}"
    elif [[ ! -x "$docker_bin" ]]; then
        docker_bin="$(command -v docker || true)"
    fi
    if [[ -z "$docker_bin" || ! -x "$docker_bin" ]]; then
        echo "Error: docker binary not found" >&2
        exit 1
    fi
    exec "$docker_bin" "$@"
}

if [[ $# -lt 1 ]]; then
    echo "Error: op_docker_readonly requires a subcommand" >&2
    exit 1
fi

SUBCMD="$1"
shift

case "$SUBCMD" in
    --version)
        [[ $# -eq 0 ]] || { echo "Error: unexpected arguments" >&2; exit 1; }
        if ver_json="$(_unix_docker_query "/version")"; then
            ver="$(printf '%s' "$ver_json" | sed -n 's/.*"Version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
            if [[ -n "$ver" ]]; then
                echo "Docker version $ver"
                exit 0
            fi
        fi
        exec_docker --version
        ;;
    info)
        if [[ $# -eq 0 ]]; then
            if ping_out="$(_unix_docker_query "/_ping")" && [[ "$ping_out" == "OK" ]]; then
                echo "OK"
                exit 0
            fi
            exec_docker info
        elif [[ $# -eq 2 && "$1" == "--format" && "$2" =~ ^[a-zA-Z0-9.{}\ _-]+$ ]]; then
            if [[ "$2" == "{{.ServerVersion}}" ]]; then
                if ver_json="$(_unix_docker_query "/version")"; then
                    ver="$(printf '%s' "$ver_json" | sed -n 's/.*"Version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')"
                    if [[ -n "$ver" ]]; then
                        echo "$ver"
                        exit 0
                    fi
                fi
            fi
            exec_docker info --format "$2"
        else
            echo "Error: disallowed arguments for docker info" >&2
            exit 1
        fi
        ;;
    ps)
        if [[ $# -eq 3 && "$1" == "--all" && "$2" == "--format" && "$3" == "{{json .}}" ]]; then
            exec_docker ps --all --format "{{json .}}"
        elif [[ $# -eq 2 && "$1" == "-a" && "$2" == "--format" ]] || [[ $# -eq 3 && "$1" == "-a" && "$2" == "--format" ]]; then
            FMT="${3:-}"
            if [[ "$FMT" == "{{.Ports}}" || "$FMT" == "{{.ID}}||{{.Names}}||{{.Image}}||{{.Status}}" ]]; then
                exec_docker ps -a --format "$FMT"
            fi
        elif [[ $# -eq 2 && "$1" == "--format" && "$2" == "{{.ID}}||{{.Names}}||{{.Image}}||{{.Status}}" ]]; then
            exec_docker ps --format "$2"
        elif [[ $# -eq 1 && ( "$1" == "--all" || "$1" == "-a" ) ]]; then
            exec_docker ps "$1"
        elif [[ $# -eq 0 ]]; then
            exec_docker ps
        fi
        echo "Error: disallowed arguments for op_docker_readonly ps" >&2
        exit 1
        ;;
    inspect)
        if [[ $# -eq 3 && "$1" == "-f" && ( "$2" == "{{.Id}}" || "$2" == "{{.State.Running}}" || "$2" == "{{.State.Health.Status}}" || "$2" == "{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}" ) && "$3" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$ ]]; then
            exec_docker inspect -f "$2" "$3"
        fi
        echo "Error: invalid arguments for op_docker_readonly inspect" >&2
        exit 1
        ;;
    port)
        if [[ $# -eq 2 && "$1" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ && "$2" =~ ^[0-9]{1,5}/(tcp|udp)$ ]]; then
            exec_docker port "$1" "$2"
        fi
        echo "Error: invalid arguments for op_docker_readonly port" >&2
        exit 1
        ;;
    logs)
        if [[ $# -eq 3 && "$1" == "--tail" && "$2" =~ ^[0-9]{1,3}$ && "$3" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ ]]; then
            if (( 10#$2 >= 1 && 10#$2 <= 200 )); then
                exec_docker logs --tail "$((10#$2))" "$3"
            fi
        elif [[ $# -eq 5 && "$1" == "--since" && "$2" =~ ^[0-9]{9,12}$ && "$3" == "--tail" && "$4" =~ ^[0-9]{1,3}$ && "$5" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$ ]]; then
            if (( 10#$4 >= 1 && 10#$4 <= 100 )); then
                exec_docker logs --since "$2" --tail "$((10#$4))" "$5"
            fi
        fi
        echo "Error: invalid arguments for op_docker_readonly logs" >&2
        exit 1
        ;;
    network)
        if [[ $# -eq 1 && "$1" == "ls" ]]; then
            exec_docker network ls
        fi
        echo "Error: disallowed docker network read subcommand" >&2
        exit 1
        ;;
    *)
        echo "Error: Disallowed op_docker_readonly subcommand: $SUBCMD" >&2
        exit 1
        ;;
esac
