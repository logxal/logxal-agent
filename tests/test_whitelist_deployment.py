import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from executor.whitelist import is_command_whitelisted

def test_deployment_commands_allowed():
    whitelist = ["ls", "echo"]
    
    # Allowed
    cmd = "docker compose -f /opt/logxal-apps/test-app/docker-compose.yml up -d"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is True
    
    cmd = "docker compose -p test-app -f /opt/logxal-apps/test-app/docker-compose.yml up -d"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is True

    cmd = "git clone https://github.com/test/repo /opt/logxal-apps/test-app"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is True

def test_deployment_commands_rejected_path_traversal():
    whitelist = ["ls", "echo"]
    
    # Rejected because of path traversal outside /opt/logxal-apps
    cmd = "docker compose -f /etc/shadow up -d"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is False
    assert "Path traversal" in reason or "Command not in whitelist" in reason

    # Rejected because the path attempts to escape the deployment root
    cmd = "docker compose -f /opt/logxal-apps/test-app/../secrets/docker-compose.yml up -d"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is False
    assert "Path traversal" in reason


def test_deployment_destroy_command_allowed():
    whitelist = ["ls", "echo"]
    cmd = "rm -rf /opt/logxal-apps/test-app"
    is_allowed, reason = is_command_whitelisted(cmd, whitelist)
    assert is_allowed is True
