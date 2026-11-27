# Result 11: report

- **Module:** report (phase 2a): `core/report.py`, `steps/s8_report.py`, report models, `guardian run` ends with s8
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261127T094735Z-3e06` (kept in `runs/`); `raw/` holds `report.html`, `report.json`, `s8.json`, `run.json`, CLI output and `check.txt`
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1; database snapshot `.cache/db/2026-11-27/`; KEV catalog 2026.11.25, EPSS scores dated 2026-11-26 (unchanged from result 10)
- **Time:** about 70 s for s1 to s8

## Key counts

| What | Count | Cross-check |
|---|---|---|
| s1 to s4 | ok; 315 findings, 315 scored, 0 critical, 9 high, 297 medium, 9 low | equal to result 10 |
| `report.html` | 1,305,665 bytes, one section per finding (315), in s4 order | |
| Numbers keyed in the HTML | 3,773: 30 counts, 315 overview scores, 315 scores, 315 confidences, 1,575 factor values, 1,222 CVSS base scores, 1 finding count | each one equals the value read straight from `steps/*.json`: 0 mismatches |
| CVSS rows | 1,564 = every score s3 stored; 304 marked chosen = findings with a chosen CVSS | 11 findings with no CVSS show their label |
| Evidence cited | 652 records, 0 missing; each links to its raw file | |
| Audit chain | intact | `audit.verify()` |
| Outside requests | none: no script, stylesheet, font, image or frame | |
| Dependency paths | 315 of 315 have a path; 194 start at goof itself, 121 at a package with no parent edge in Syft's graph | B-028: devDependencies (snyk 51, nodemon 36, browserify 28) and two orphans (uglify-js 5, kerberos 1); the report says how paths start |
| Em dashes | 1, inside the js-yaml advisory summary (quoted data, not our copy) | |

## What a reader sees

Steps and their status (s5 to s7 not run), the counts, the KEV and EPSS data used, a line saying reachability is unknown for 315 of 315 findings and exposure for 315 (priors), then the findings table and one section per finding: band word with colour, score and confidence, package and path, fix, every CVSS score, the five factors with grade and basis, and the evidence. No AI opinion: no agent ran.

## Change against the previous result (10-prioritise-vuln)

- s1 to s4 unchanged. New: `report.html`, `report.json`, `steps/s8.json`; s8 recorded in `run.json`.
