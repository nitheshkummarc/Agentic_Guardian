# Result 14: npm plugin

- **Module:** npm plugin (phase 3): `guardian/packages/npm/` (inventory, signals, build files, `.npmrc` leaks, registry archive refs, reachability, `rules.toml`, `knowledge.md`, `data/popular.txt`), `core/fetch.py`, plugin hooks in `core/base.py` and the steps
- **Date:** 2026-12-06
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261206T124343Z-b2c7` (kept in `runs/`); `raw/` holds `steps/*.json`, `report.json`, `report.html`. The first run `20261206T122653Z-583e` (before B-037) made the registry queries; this one read them from `.cache/fetch/`.
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `.cache/db/2026-12-06/` (new: the 2026-11-27 one was older than `db_max_age_days = 1`)
- **Registry traffic:** 948 version queries to registry.npmjs.org on the first run (public names and versions only, D63), 0 on the second

## Key counts (goof)

| What | Count | Cross-check |
|---|---|---|
| Components | 987 (35 direct, 415 dev-only, 980 with a lockfile line) | equal to result 13; direct = 32 dependencies + 3 devDependencies in `package.json` |
| Edges | 1,649, all from `package-lock.json`; Syft's 3,213 replaced | Syft links a name to every installed version (721 package/name pairs, 1,580 unsupported edges), B-037; 16 lockfile edges Syft lacked, among them `goof -> snyk`, `nodemon`, `browserify` (the dev root edges, B-028) |
| Gaps | 0 | `package.json` now counts as covered by its direct dependencies (B-035) |
| Findings without a dependency path | 0 of 324 | |
| Integrity | 948 checked: 532 match, 416 sha1-only (weak), 0 mismatch; 326 bundled (inside `nyc`), 0 not checked, 0 private | lockfile counts by hand: 1,274 entries = 948 + 326 |
| Package signals | 4 install scripts (core-js, fsevents, kerberos, nodemon), 1 weak-integrity note (416 entries), 1 typosquat (`npmconf` vs `npm-conf`) | install scripts equal `hasInstallScript` entries in the lockfile; `npmconf` is a real, old package: a false positive of the heuristic, kept because punctuation-only lookalikes are a real attack pattern |
| Build-file signals | `npm install` in `Dockerfile` line 10 | by hand; line 9 `npm update` is not an install |
| Signals total | 9 (2 CI from result 13 + 7) | |
| Reachability | 26 packages R1 (imported in app code), 9 direct dependencies R0; 3 findings capped by `not_imported_cap` | |
| Scored in s4 | 333 = 324 vulnerabilities + 9 signals (0 critical, 38 high, 282 medium, 13 low) | |

## Change against the previous result (13-signals)

- Vulnerabilities 315 -> 324: 9 new advisories from the 2026-12-06 database (cross-spawn x6, glob x2, mongoose x1); none removed.
- High 9 -> 38 (37 vulnerabilities + the typosquat signal): exposure is now known from the dev flag. All 37 High vulnerabilities are production packages with exposure 1.0 (production, internet-facing) where the prior was 0.6; none of them is a new advisory. 81 dev-only findings dropped to exposure 0.3.
- Signals 2 -> 9 (above). Secrets 0, unchanged.

## Follow-up: typosquat age rule (B-039, 2026-12-06)

Run `20261206T140044Z-981f`, same command and database snapshot: 8 signals (the `npmconf` typosquat is gone: `npmconf` was published in 2012, `npm-conf` in 2017; noted as "1 lookalike names not flagged"), 332 scored (0 critical, 37 high, 282 medium, 13 low). Components, edges, vulnerabilities, integrity and reachability counts equal the run above. Registry traffic: 2 package documents (`npmconf`, `npm-conf`).
