# Result 20: python plugin

- **Module:** python plugin (phase 6): `packages/python/` (requirements, PEP 621 and Pipfile inventory, index-URL leaks, R1 import search, agent tools, `replace_line` plans, pip sandbox plans), s3's Grype run on plugin-only purls (D72), `PackageType.vendored`
- **Date:** 2026-12-07
- **Tools:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `2026-12-06` (PyPI OSV database added to it by the python-app run)
- **Docker:** not installed; s6 is `not_run` in every run

## goof (the end-to-end target)

```
uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner
```

Run `20261207T082918Z-a1eb`:

```
s1 ok, 2 manifests routed
s2 ok: 987 components, 1649 edges, 0 gaps
s3 ok: 324 vulnerabilities, 231 advisories, 0 secrets, 8 signals, database snapshot 2026-12-06
s4 ok: 332 scored (0 critical, 37 high, 282 medium, 13 low, 0 info), 1 in KEV
s5 ok: 5 AI opinions, 6 agent calls
plans ok: 96 actionable, 6 manual (0 secrets), 39 major
s6 not_run: waiting for Gate A2: no set approved yet; Docker not installed
```

goof has no Python file, so the plugin routes nothing and the purl scan does not run (`plugin_purls` 0, `grype_purls` 0, no `raw/plugin-purls.txt`). Against result 19 (run `20261207T063224Z-c322`): every s2, s3, s4 and plans count is equal; the 987 components (direct, dev, found_by), the 324 findings (purl, advisory, aliases, found_by, fixes, severity) and the 102 plans (package, kind, target) are equal one by one. The only new keys are the two zero counts above.

s5 differs, as it can between any two live runs: result 19's five calls all failed (HTTP 429 and 400), so the replay cache held nothing and this run called Groq again (48,807 tokens in, 4,606 out): V0146 triaged by `openai/gpt-oss-120b`, four triage calls failed with HTTP 429 `rate_limit_exceeded`, and its challenge stopped at `budget_s`. Scores and plans do not read agent output, so nothing else moved.

## Python fixtures (the plugin at work)

goof cannot show a Python result, so the CLI ran on the two Python fixtures built by `tests/fixtures/build.py`, passed as folders like any user input. A run config set `[agents] triage_top_n = 0` and `challenge_max = 0`: no model calls, so the Groq daily quota stays for the phase 6 agent evals.

```
uv run guardian run <fixture folder> --consent-by Owner --config <no-agents config>
```

| Fixture | Run | Result |
|---|---|---|
| python-app | `20261207T084407Z-219a` | s2: requests@2.19.1 (line 1) and urllib3@1.24.1 (line 2), direct, found by python and syft; gap `flask>=2.0` "unpinned: no exact version to inventory". s3: 20 findings, 18 from both scanners (requests 5, urllib3 13), 2 OSV-only on `flask@2.0` with version_source `scanner` (OSV took the range's lower bound, D59); every finding matches an advisory or alias in `tests/expected/python-app.toml`, none missing. s4: R1 for requests (`app.py` imports it), no R0. Plans: `requests==2.19.1` -> `requests==2.33.0` and `urllib3==1.24.1` -> `urllib3==2.8.0` as `replace_line` on lines 1 and 2; flask manual "requirements entry not pinned with ==" |
| python-pyproject-app | `20261207T084133Z-0f0c` | s2: jinja2@2.10 from `pyproject.toml` line 6, found by python only (Syft reads no PEP 621 dependencies); gap `click>=8.0`. s3: `raw/plugin-purls.txt` holds `pkg:pypi/jinja2@2.10`; the Grype purl run gives 6 findings labelled `grype-purls`, the 6 advisories of `tests/expected/python-pyproject-app.toml`. Plan: manual "format not supported in v1", note "jinja2 pinned in pyproject.toml" |

## Found while running

The first python-app run (`20261207T084044Z-7a6d`) stopped after s2: moving the newly downloaded PyPI OSV database into the snapshot raised `PermissionError` (WinError 5). B-069, fixed in its own commit (`2c68841`): the move retries for a few seconds and a lasting failure is a recorded `DbError`. The rerun added PyPI to the snapshot and completed.

## raw/

`goof/`, `python-app/`, `python-pyproject-app/`: `steps/` and `report.json` of each run (plus `plugin-purls.txt` and `grype-purls.json` for the pyproject run); `python-app-crash/steps/` from the run B-069 stopped; `goof-cli.txt`, the CLI output.
