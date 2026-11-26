# Result 04: tool probe

- **Module:** tool probe (phase 0)
- **Date:** 2026-11-27
- **Command:** `uv run python scripts/probe_tools.py --target https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --day 2026-11-27`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912` (checked out commit confirmed), analysed read-only
- **Run id:** none yet (run folders come with s1); output in `raw/` (git-ignored)
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1, each with our config from `config/tools/`, empty working dir and HOME
- **Databases:** Grype v6.1.10 built 2026-11-26T06:22:34Z; OSV offline snapshot `.cache/db/2026-11-27/`

## Key counts

| What | Count | Cross-check |
|---|---|---|
| Syft artifacts | 1,067 (1,055 npm, 12 GitHub Actions) | 1,055 npm artifacts are 981 unique name@version: the 980 unique lockfile entries plus the root `goof@1.0.1`; none missing either way |
| Lockfile | `package-lock.json` v2, 1,274 entries, 980 unique name@version | |
| Direct dependencies | 32 prod + 3 dev in `package.json` | all 35 present in Syft |
| Syft dependency edges | 3,838 | |
| Grype | 335 matches, 229 unique advisory ids (48 Critical, 153 High, 107 Medium, 27 Low) | |
| OSV-Scanner | 139 vulnerable packages, 229 unique advisory ids (exit 1) | same 229 as Grype by id or alias; 0 only in one scanner |
| Gitleaks (default rules) | 0 findings | git mode on history reachable from the commit, all branches, and `dir` at HEAD all give 0 |

## Facts for later modules

- Syft repeats a name@version once per nested `node_modules` path: s2 dedupes by purl.
- GitHub Actions in `.github/workflows/` appear as `pkg:github/...` components.

## Change against the previous result (03-fixtures)

First run on the test target; no earlier counts to compare. Later modules compare against these numbers.
