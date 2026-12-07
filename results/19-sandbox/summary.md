# Result 19: sandbox (s6)

- **Module:** sandbox (phase 5): `core/sandbox.py` hardened `docker run`, `steps/s6_sandbox.py`, npm relock and test plans (`packages/npm/sandbox.py`), `guardian step s6`
- **Date:** 2026-12-07
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Run id:** `20261207T063224Z-c322` (kept in `runs/`); `raw/` holds the CLI output, the real `s6.json`, and the scripted-Docker outputs below
- **Tools:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `2026-12-06`; image `node:22-bookworm-slim@sha256:d20a7b8b...` from `tools/tools.lock`
- **Docker:** not installed on this machine (owner decision 2026-12-07: phase 5 without Docker)

## The real run

s1 to s5 and plans as in result 17 (987 components, 324 vulnerabilities, 332 scored, 102 plans). s6 is recorded, never skipped silently:

```
s6 not_run: waiting for Gate A2: no set approved yet; Docker not installed
```

`raw/s6-goof-real.json` holds `status: not_run`, `verdict: null`, that note; the report's s6 line shows it.

## Scripted Docker (commands recorded, never executed)

To check s6 end to end without Docker, a copy of the run (`.cache/e2e-s6/`) went through A1 (lodash, debug, minimist, mongodb), the set and A2 over HTTP, with the approver name `e2e-check (Claude, verification copy)`. Every `docker run` the code built was recorded and answered "exit 0" without running anything. The rescan used the real scanners on the real snapshot.

| Check | Result | Why |
|---|---|---|
| set_hash | pass | A2 approved this exact hash; the stored files still hash to it |
| apply | pass | 2 files from set A0001, byte for byte |
| install | warn | `npm ci --ignore-scripts`: 4 packages declare install scripts, installed with scripts off |
| build | pass | goof has a `build` script (`browserify`), run with no network |
| test | pass | scripted; goof's test script is `snyk test`, which needs network and an account, so a live run will fail here honestly |
| rescan | fail | the scripted relock did not regenerate the lockfile, so Grype and OSV-Scanner still report all 36 targeted findings (324 of 324 remain) |

Verdict **FAILED**, so each plan was retried alone: P0018, P0047, P0054, P0057 all PARTIAL (install and tests pass, retries never rescan, so never VERIFIED). This is the expected answer: without a real relock nothing is fixed, and the code says so.

`raw/docker-commands.txt` holds all 20 commands (set relock; set install, build, test; then relock, install, build, test for each of the 4 retries). Each one:

```
docker run --rm --pull never --platform linux/amd64 --user 1000:1000 --read-only
  --tmpfs /tmp:rw,nosuid,size=1g --cap-drop ALL --security-opt no-new-privileges
  --memory 2g --cpus 2 --pids-limit 512 --network bridge|none
  --mount type=bind,source=<the throwaway copy>,target=/work --workdir /work
  --env HOME=/tmp --env npm_config_cache=/tmp/.npm --env npm_config_update_notifier=false
  docker.io/library/node:22-bookworm-slim@sha256:d20a7b8b4184bf74fe77499b5460a3d69e582bc733d50287e40c3fe791764851
  npm install --package-lock-only | npm ci | npm run build | npm test
  --registry https://registry.npmjs.org/ --userconfig /dev/null --ignore-scripts --no-audit --no-fund
```

`--network bridge` appears 10 times (relock and install), `--network none` 10 times (build and test). No command mounts the Docker socket.

## Change against the previous result (18, approval API)

- s1 to s5 and plans unchanged (same counts as results 17 and 18).
- New: `steps/s6.json` on every `guardian run` (not_run with the reason), the s6 line in the report with that note, and `guardian step s6`.
- Found while running: B-063 (rescan with a relative run folder), fixed.

## Owner to-do

Install Docker Desktop (WSL 2), run `uv run guardian doctor` (pulls the pinned images), then approve a set at A1 and A2 and run `uv run guardian step s6 --run <id> --set <A000N>` for the first live check of relock, `npm ci` and the lockfile-mismatch behaviour (`docs/PHASES.md` Deferred).
