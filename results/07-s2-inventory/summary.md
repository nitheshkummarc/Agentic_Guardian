# Result 07: s2 inventory

- **Module:** s2 inventory (phase 1)
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261126T204118Z-559e` (kept in `runs/`); `raw/` holds `s2.json`, `run.json`, `evidence.jsonl`, CLI output
- **Tool versions:** syft 1.57.2 (with `config/tools/syft.yaml`)

## Key counts

| What | Count | Cross-check |
|---|---|---|
| Syft artifacts | 1,067 | same as result 04 |
| Components (one per purl) | 987: 981 npm, 6 GitHub Actions | unique purls counted independently from `raw/syft.json`: 987; npm name@version: 981 = 980 lockfile entries + root (result 04) |
| Edges | 3,213 | unique dependent -> dependency pairs counted independently from `raw/syft.json`: 3,213 |
| Artifacts without purl | 0 | |
| CycloneDX components / file components | 1,072 / 5 | file components counted, not inventoried |
| Components with more than one location | 3 | |
| Coverage gaps | 0 | no plugin routes manifests in phase 1 |
| direct / dev known | 0 | unknown without a plugin (design rule 3) |
| Evidence | E0001 `raw/syft.json`, E0002 `raw/sbom.cdx.json` with sha256 | |

## Change against the previous result (06-s1-intake)

s1 unchanged (same commit, 60 files). New: the inventory. The first run gave 985 components; the 2 missing were GitHub Actions merged by the dropped purl subpath (B-016), fixed before this result.
