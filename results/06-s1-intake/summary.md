# Result 06: s1 intake

- **Module:** s1 intake (phase 1)
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261126T203204Z-2239` (kept in `runs/`); `raw/` holds `s1.json`, `run.json`, `audit.jsonl` and the CLI output
- **Tool versions:** recorded in `run.json` (syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1)

## Key counts

| What | Result | Cross-check |
|---|---|---|
| Status | ok, exit 0 | |
| Snapshot | commit `add14ba5...`, history `full` | same commit and 113 commits as results 04 and 05 |
| Files walked | 60 | `git ls-files` at the commit: 60 |
| Symlinks in the tree | 0 | `git ls-files -s` mode 120000: 0 |
| Manifests routed | 0 | no plugin folders in phase 1: note "manifests are found by Syft in s2 (generic)" |
| Conflicts, plugin errors | 0, 0 | |
| Audit chain | consent, then snapshot; linked | |

## Change against the previous result (05-core-foundation)

Same commit and history; now through the CLI with `steps/s1.json` and `run.json` written. No inventory yet (s2 next).
