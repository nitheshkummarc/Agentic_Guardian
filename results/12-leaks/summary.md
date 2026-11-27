# Result 12: leaks

- **Module:** leaks (phase 2b): Gitleaks wrapper in `core/scanners.py`, `core/redact.py`, `rules/files.py`, `rules/secret_severity.toml`, leaks in s3, the `secret` kind in s4, secrets in the report
- **Date:** 2026-11-27
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261127T114740Z-b101` (kept in `runs/`); `raw/` holds `s3.json`, `s4.json`, `run.json`, `gitleaks.json`, `report.html`, CLI output
- **Tool versions:** gitleaks 8.30.1 with `config/tools/gitleaks.toml`; syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1; database snapshot `.cache/db/2026-11-27/`
- **Time:** about 70 s for s1 to s8

## Key counts (goof)

| What | Count | Cross-check |
|---|---|---|
| Commits scanned by Gitleaks (git mode, no-checkout clone) | 113, full history, no cap | `git rev-list --count HEAD` |
| Secrets found | 0 | a plain `gitleaks git` run on a separate clone with Gitleaks' defaults: 0 |
| rules/files.py | 0 | by hand: no `.env` or key file ever added; the Dockerfile has no `ARG`/`ENV`; both workflow tokens are `${{ secrets.SNYK_TOKEN }}` references, correctly not flagged |
| `raw/gitleaks.json` | `[]` | |
| Vulnerabilities, scores, report | 315 findings, 315 scored, report renders | equal to result 11 |

## The same command on the planted-secrets fixture

goof has no committed secret, so the CLI was also run end to end on a freshly built `planted-secrets` fixture (`uv run guardian run .cache/e2e-planted/planted-secrets --consent-by Owner`, run `20261127T114830Z-ca28`, `raw/cli-planted.txt`, `raw/check-planted.txt`):

| Secret | Where | Shown | Score, band |
|---|---|---|---|
| aws-access-token, `app/settings.py` | HEAD | `AKIA` | 90, Critical |
| github-pat, `.env` | HEAD | `ghp_` | 84, High |
| github-pat, `.github/workflows/deploy.yml` | HEAD | `ghp_` | 84, High |
| slack-bot-token, `Dockerfile` | HEAD | `xoxb-` | 84, High |
| private-key, `deploy/id_rsa` | history only | `-----BEGIN` | 78, High |
| env-file (rules), `.env` | HEAD | nothing | 74, High |
| key-file (rules), `deploy/id_rsa` | history only | nothing | 72, High |
| github-pat, `tests/test_config.py` | HEAD, test path | `ghp_` | 60, Medium |

All 6 file secrets and both planted files are found; the commit-message secret is not (Gitleaks does not scan messages). Every score equals 40 severity + 20 x 0.6 + 30 exposure + 10, by hand. Confidence 80 on each (exploitability unknown, D60). No planted value, its first 12 characters or a key body line appears in any of the 17 files Guardian wrote; `raw/gitleaks.json` holds only allow-listed fields.

## Change against the previous result (11-report)

- goof: unchanged findings and scores; s3 now also records a Gitleaks scan (ok, 113 commits) and 0 secrets.
- New in every run: `raw/gitleaks.json`, `secret_match` evidence, a Secrets section in the report.
