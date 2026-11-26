# Result 05: core foundation

- **Module:** core foundation (phase 1)
- **Date:** 2026-11-27
- **Command:** the core pieces driven directly (no CLI step yet): `workspace.new_run()`, `safety.check_git_url()` and `consent()`, `gitops.snapshot()` with `[leaks] scan_history = true`, `gitops.scan_clone()`, `evidence.Store.add()`, `audit.append()` and `verify()`, `plugins.discover()`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261126T202748Z-1c12` (kept in `runs/`)

## Key counts

| What | Result |
|---|---|
| URL check | allowed (`github.com`, owner/repo path) |
| Snapshot | commit `add14ba59e98240d9e00a235dd7d42cd61ae9912`, history `full`, 113 commits, 10.5 s |
| Snapshot config | `core.symlinks=false` persisted |
| Scan clone | `.git` only, no working files |
| Evidence | `E0001` (snapshot) |
| Audit chain | 2 events, intact |
| Plugins | 0 loaded, 0 errors (no plugin folders in phase 1) |

## Change against the previous result (04-tool-probe)

Same commit; 113 commits matches the probe's clone. No inventory or findings yet (s1 and s2 next).
