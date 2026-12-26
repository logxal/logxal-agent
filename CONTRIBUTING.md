# Contributing to Logxal Agent

Thank you for helping keep `logxal-agent` lightweight, secure, and reliable!

## Core Engineering Principles

1. **Zero `shell=True`:** Every subprocess call must pass an explicit argv list with validated inputs.
2. **Conservative Dependencies:** Keep `requirements.txt` strictly limited to MIT/BSD/Apache runtime libraries with exact pinned versions (`==x.y.z`).
3. **`~50–85 MB` Steady-State RSS Budget (`MemoryMax=192M`):** Never buffer unbounded logs or run heavy builds inside the agent process.
4. **Test Coverage:** Security-sensitive changes (whitelist, runner, sudoers wrappers, deploy runner) must include unit tests in `tests/`.

## Submitting a Pull Request

1. Fork the repository and create a feature branch from `main`.
2. Install dev dependencies: `pip install -r requirements-dev.txt`.
3. Run the full verification suite before pushing:
   ```bash
   python3 -m pytest tests/ -q
   ruff check .
   bandit -r . -x tests
   bash -n install.sh update.sh uninstall.sh audit.sh harden.sh sudoers-ops/*.sh
   ```
4. Sign your commits (`git commit -S`) and open a Pull Request describing the problem, design, and security impact.
