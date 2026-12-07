# Result 17: remediation (fix plans)

- **Module:** remediation (phase 5): `steps/s5_plans.py`, `core/edits.py`, npm `plan_fix` and semver `version_key`
- **Date:** 2026-12-07
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** `https://github.com/snyk-labs/nodejs-goof` at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261206T192402Z-8270` (kept in `runs/`); `raw/` holds `plans.json`, `run.json` and the CLI output
- **Tools:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `2026-12-06`
- **Steps:** s1 to s5, plans and s8 all `ok`

## Counts

| Item | Value | Source |
|---|---|---|
| Plans | 102: 96 actionable, 6 manual | `steps/plans.json` `counts` |
| Major version changes | 39 (all flagged) | `counts.major` |
| Edits | 17 direct dependency edits, 82 `overrides` entries, all in `package.json` | edits of the 96 actionable plans |
| Manual | 5 "no published fix" (babel-traverse, dicer, hbs, lodash.set, request); 1 spec v1 does not rewrite (morgan `latest`) | `reason` of each manual plan |
| Secrets | 0 (goof has none at this commit, as in result 12) | `counts.secret` |

## Checked by hand

- Every manual reason, all 39 major plans and the 17 direct edits were compared with `steps/s3.json` `fixed_in` and goof's `package.json`. Every direct edit raises the version; prefixes `^` and `~` are kept.
- Five targets recomputed from the OSV API, independent of our scanners (2026-12-07): body-parser 1.9.0 to 1.20.9 (GHSA-27r3-jxmh-p828), express 4.12.4 to 4.20.0 (GHSA-qw6h-vgh9-j6wx), moment 2.15.1 to 2.29.2 (GHSA-8hfj-j24r-96c4), marked 0.3.5 to 4.0.10 (GHSA-5v2h-r2cx-5xgj), validator 13.5.2 to 13.15.22 (GHSA-vghf-hv5q-vc2g). All five equal the plans.
- lodash.set "no published fix" agrees with OSV GHSA-p6mc-m468-83gw, which lists lodash.set with no fixed event.

## Change against the previous result (16, triage agents; pipeline run of result 15)

- s1 to s4 unchanged: 987 components, 1,649 edges, 324 vulnerabilities, 231 advisories, 8 signals, 332 scored (37 high, 282 medium, 13 low), 1 KEV.
- New: `steps/plans.json` and the `plans` status in `run.json`.
- A first run (`20261206T191515Z-9400`) lowered goof's direct `mongodb ^3.5.9` to `^3.1.13` because a copy under mongoose was vulnerable (B-054). After the fix the mongodb plan holds only `overrides.mongodb = "$mongodb"`; no other plan changed.
