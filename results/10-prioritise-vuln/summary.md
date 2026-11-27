# Result 10: prioritise vuln

- **Module:** prioritise vuln (phase 2a): `core/intel.py` (CISA KEV, FIRST EPSS, dated cache), `steps/s4_prioritise.py` (kind `vuln`), s4 models, `guardian run` runs s4
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261127T092728Z-d9d0` (kept in `runs/`; an earlier run `20261127T091322Z-22ad` before the R0 to R3 change gave identical scores); `raw/` holds `s3.json`, `s4.json`, `run.json`, `intel/kev.json`, `intel/epss.json`, CLI output and `check.txt`
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1; database snapshot `.cache/db/2026-11-27/` (unchanged from result 09)
- **Intel:** CISA KEV catalog `2026.11.25` (1805 entries), fetched 2026-11-27 into `.cache/intel/2026-11-27/kev.json`; FIRST EPSS scores dated 2026-11-26, 213 CVEs asked in 5 requests
- **Time:** about 70 s for s1 to s4

## Key counts

| What | Count | Cross-check |
|---|---|---|
| s1 to s3 | ok; 987 components, 315 findings, 227 advisories | s3 equals result 09 finding by finding (id, purl, advisory) |
| Findings scored | 315, one each | equals s3; ids unique |
| Scores recomputed from the factors and the config weights | 0 mismatches of 315 | independent script (`raw/check.txt`) |
| Bands critical / high / medium / low / info | 0 / 9 / 297 / 9 / 0 | |
| KEV-listed | 1: jquery 2.2.4 GHSA-jpcq-cgw6-v4j6 (CVE-2020-11023, added 2025-01-23), score 74.7, High | Grype's own database lists the same single CVE as known exploited; KEV CSV row checked by hand |
| EPSS | 213 CVEs asked, 212 scored, 1 with no score (CVE-2022-24304: unknown, prior) | 3 hand-checked values from first.org equal; against Grype's copy (dated 2026-11-25) 207 in common, largest difference 0.0028 |
| No CVE (GHSA only) | 22: exploitability prior 0.4, graded unknown, never 0 | R3-4 |
| No CVSS score | 11: severity from the label (high 6, medium 4, low 1), graded heuristic | R3-4; same 11 as result 09 |
| Confidence shown | 65 for 292 findings, 40 for 23 | 65 = no reachability and no dev flag (35 of the weight unknown); 40 = also exploitability unknown |
| Scanner-chosen versions | 0 | none in s3 either |
| Overrides applied | 0 | the KEV finding's raw 74.7 is already above the High floor |

## Read this before acting on the bands

Reachability and exposure are unknown for all 315 findings: no npm plugin yet reads the app's source (R0 to R3) or the lockfile's dev flags (phase 3, owner decision to keep the phase order). Both take their priors, so the order comes mainly from CVSS and EPSS: 297 findings land Medium, none Critical, and 43 of the 47 critical-label findings land Medium because their EPSS is low (116 findings have EPSS below 0.01). This follows the design (CVSS alone over-flags), but it is half the picture until phase 3.

What to act on first from this run, by real-world exploitation: 11 packages are KEV-listed or have an EPSS of 0.1 or more, and each has a fixed version: jquery 2.2.4 (KEV, EPSS 1.0 and 0.99; fix 3.5.0), y18n 3.2.1 and 4.0.0 (0.70), st 0.2.4 (0.34), ejs 0.8.8 and 1.0.0 (0.28), lodash 4.17.4, 4.17.10, 4.17.15 (0.21), netmask 1.0.6 (0.15), adm-zip 0.4.7 (0.14).

## Change against the previous result (09-vulnerability-scan)

- s1 to s3 unchanged. New: s4 scores, `raw/intel/`, evidence records of kind `intel`.
- Design v3.7 (owner): label severity at CVSS 3.1 range midpoints; exposure dev 0.3, production 0.8, production and internet-facing 1.0; confidence = weight of factors not graded unknown; scanner-chosen versions capped at inferred and unconfirmed; reachability levels R0 to R3 (0.1, 0.5, 0.8, 1.0), R0 only for a direct dependency and never for KEV (D59, D12, D13).
