## Summary
Describe what changed and why.

## Security & Resource Checklist
- [ ] No `shell=True` subprocess invocations introduced
- [ ] No new unpinned or copyleft runtime dependencies in `requirements.txt`
- [ ] Preserves `~50–85 MB` steady-state daemon RAM footprint (`MemoryHigh=128M`, `MemoryMax=192M`, `CPUQuota=30%`) cgroup compliance
- [ ] Unit tests added/updated in `tests/` and passing locally
- [ ] `bash -n` and `shellcheck` pass for any modified `.sh` scripts
