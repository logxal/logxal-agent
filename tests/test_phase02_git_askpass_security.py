"""Agent Phase 02 BA-02 GitHub OAuth GIT_ASKPASS security regression tests."""

from __future__ import annotations

import os
from unittest.mock import patch

from executor.runner import _prepare_command_secret_context


def test_ba02_git_askpass_rejects_non_github_url_and_hardens_github_clone(tmp_path):
    with patch("executor.runner._secret_tmp_dir", return_value=str(tmp_path)):
        # Spoofed host containing "github.com" in path must NEVER materialize git_token or GIT_ASKPASS
        spoof_args = ["git", "clone", "--depth", "1", "https://attacker.example/github.com/repo.git", "/tmp/dst"]
        args_bad, eff_bad, env_bad, paths_bad = _prepare_command_secret_context(
            spoof_args,
            spoof_args,
            {},
            {"git_token": "gho_secret_oauth_token_12345"},
        )
        assert "GIT_ASKPASS" not in env_bad
        assert paths_bad == []
        assert "-c" not in args_bad
        assert eff_bad == spoof_args

        # Genuine https://github.com clone gets http.followRedirects=false and host-pinned askpass
        good_args = ["git", "clone", "--depth", "1", "https://github.com/logxal/app.git", "/tmp/dst"]
        args_ok, eff_ok, env_ok, paths_ok = _prepare_command_secret_context(
            good_args,
            good_args,
            {},
            {"git_token": "gho_secret_oauth_token_12345"},
        )
        assert "GIT_ASKPASS" in env_ok
        assert args_ok[:3] == ["git", "-c", "http.followRedirects=false"]
        assert eff_ok[:3] == ["git", "-c", "http.followRedirects=false"]
        ak_path = env_ok["GIT_ASKPASS"]
        assert os.path.isfile(ak_path)
        ak_body = open(ak_path, encoding="utf-8").read()
        assert "https://github.com" in ak_body
        assert "@github.com" in ak_body
        assert len(paths_ok) == 2
