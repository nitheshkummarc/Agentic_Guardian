# Result 01: tools

- **Module:** tools (phase 0)
- **Date:** 2026-11-27
- **Command:** `uv run python scripts/setup_tools.py`, then `binaries.check(binaries.load_lock())`
- **Target:** none. No command takes a repository yet; the first end-to-end run on the test target comes with s1 (phase 1).
- **Run id:** none (no run folder yet)
- **Database date:** none (databases arrive in phase 2a)

## Tool versions

| Tool | Pinned | Reported by the binary | SHA-256 of the release asset matched `tools.lock` |
|---|---|---|---|
| syft | 1.57.2 | 1.57.2 | yes |
| grype | 0.122.1 | 0.122.1 | yes |
| osv-scanner | 2.7.1 | 2.7.1 | yes |
| gitleaks | 8.30.1 | 8.30.1 | yes |

## Key counts

- Tools pinned: 4; platforms per tool: 4 (windows-amd64, linux-amd64, darwin-arm64, darwin-amd64).
- Installed on this machine: 4 of 4 (windows-amd64).
- Tests: 38 passed.

## Change against the previous result

First result; nothing to compare.

`raw/` (git-ignored) holds `binaries_check.txt`, each tool's version output and the SHA-256 of each installed binary.
