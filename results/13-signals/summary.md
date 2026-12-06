# Result 13: signals

- **Module:** signals (phase 2b): `rules/docker.py`, `rules/ci.py`, `rules/rules.toml`, signals in s3, the `signal` kind in s4, signals in the report
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261127T115657Z-2004` (kept in `runs/`); `raw/` holds `s3.json`, `s4.json`, `run.json`, `report.html`, CLI output
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `.cache/db/2026-11-27/`
- **Time:** about 70 s for s1 to s8

## Key counts (goof)

| What | Count | Cross-check |
|---|---|---|
| Signals | 2: `ci-unpinned-action`, `snyk/actions/setup@master` in `.github/workflows/snyk-code.yml` line 8 and `snyk-test-sarif.yml` line 8 | by hand, every `uses:` line in the 4 workflows: the other 10 are `actions/` or `github/` (first party); `FROM node:18.13.0` is a pinned tag; no download piped into a shell anywhere |
| Signal scores | 61.5 each, Medium | 35 x 0.4 + 25 x 0.3 + 15 x 1.0 + 15 x 1.0 + 10 x 1.0, by hand; the same case is the band calibration "unpinned third-party CI action scores Medium" |
| Not reported by `rules/` | `RUN npm update`, `RUN npm install` in the Dockerfile | install commands belong to the npm plugin's `build_file_signals` (design rule 1, phase 3) |
| Scored in s4 | 317 = 315 vulnerabilities + 2 signals (0 critical, 9 high, 299 medium, 9 low) | |
| Vulnerabilities, secrets | 315, 0 | equal to result 12 |

## Change against the previous result (12-leaks)

- New: 2 signals, scored and shown in the report's Signals section. Vulnerabilities, secrets and their scores unchanged.
