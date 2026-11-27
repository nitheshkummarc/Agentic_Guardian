# Phase 2a verification record

Phase 2a builds s3 vulnerabilities on the dated database snapshot, s4 `vuln` kind with intel, and s8 report (DESIGN.md section 12). Modules in order: vulnerability scan, prioritise vuln, report.

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1 (`tools/tools.lock`). Database snapshot `.cache/db/2026-11-27/` (Grype schema v6.1.10 built 2026-11-26T06:22:34Z; OSV zips for Go, Maven, npm, PyPI). Windows 11, Python 3.11.6.

## Module: vulnerability scan (2026-11-27)

Contents: `guardian/core/dbcache.py` (new); `Score` model and `choose_cvss()` (D57, after the owner review); `grype()`, `grype_db_update()`, `osv()`, `OSV_LOCAL_ONLY` in `guardian/core/scanners.py`; `guardian/steps/s3_risks.py` (new); models `Severity`, `Vuln`, `DbVersions`, `ScanRun`, `S3Result`; `identity.match_key()`; `evidence.sha256()` (moved from `s2_inventory.py`, now streamed); `guardian run` runs s3; `scripts/probe_tools.py` uses `OSV_LOCAL_ONLY`; OSV fixture output re-recorded for hostile-config and maven-app. Tests: `tests/core/test_dbcache.py`, `tests/steps/test_db_snapshot.py`, `tests/steps/test_s3_risks.py`, `tests/contract/test_config_sweep.py`, new cases in `tests/core/test_scanners.py` and `tests/core/test_identity.py`, s3 checks in `tests/steps/test_invariants.py`.

### Probes before code

| Question | Command (through `core/proc.py`) | Answer |
|---|---|---|
| Offline scan with an ecosystem database missing | `osv-scanner scan source -r --no-ignore --offline-vulnerabilities --config <ours>` on a one-entry `Cargo.lock` | exit 127, "no offline version of the OSV database is available", stdout `{"results": []}` |
| Does `--download-offline-databases` replace an existing zip? | same with the flag, on a staged copy of the Go zip, unchanged and then altered | unchanged: kept; altered: replaced with the remote's bytes. Never used on a snapshot folder |
| Packages OSV-Scanner reports that the repo does not list | recorded output merged onto the s2 inventory | hostile-config: certifi 2026.7.22, idna, urllib3; maven-app: log4j-api. Gone with `--no-resolve` (B-020) |
| Code execution | go-app stderr | "Skipping call analysis on Go code since Go is not installed" (B-021); gone with `--no-call-analysis all` |
| Version spelling | recorded go-app output | OSV `@0.3.0`, Syft and Grype `@v0.3.0` (B-019) |

### Stage checks (testing.md, s3), all 9 fixtures with the real pinned tools

`uv run pytest tests/steps/test_invariants.py tests/contract/test_config_sweep.py`: 36 passed (run alone; an earlier run was void because a second pytest session cleared the shared `--basetemp`).

| Check | Result |
|---|---|
| every finding cites evidence that exists | yes, `vuln_match` records |
| raw files unchanged after writing | sha256 in each `tool_output` record equals the file |
| database snapshot id recorded | `raw/db_versions.json` equals `S3Result.db`; `dbcache.verify()` accepts it; Grype's own `descriptor.db.status.from` names the recorded source checksum |
| status | ok on all 9 (OSV-Scanner exit 128 "No package sources found" recorded as an ok scan of nothing on python-pyproject-app, unknown-lang, planted-secrets) |

### Known answers

| Check | Expected | Actual | Result |
|---|---|---|---|
| Every expected advisory in `tests/expected/*.toml` is one finding on its component, from both scanners | 8 fixtures (python-pyproject-app has no tool source) | recorded output: all; live run: all | PASS |
| Inventory findings equal the expected advisories grouped by shared ids (two paths) | same purls, same group count | equal on all 8, recorded and live | PASS |
| `flask>=2.0` (B-009) | visible, labelled scanner-chosen, never inventory | 2 findings `version_source = "scanner"`, OSV only, `pkg:pypi/flask@2.0`, location `requirements.txt` | PASS |
| python-pyproject-app | no invented findings for the expected jinja2 advisories | 0 findings; named gap (Python plugin, phase 6) | PASS (gap) |
| hostile-config with its configs in the repo, the working directory, HOME and tool variables | every expected advisory from both scanners, nothing scanner-chosen | all, 0 scanner-chosen | PASS |
| Hand-checked GHSA pages (`tests/expected/ghsa-checked.toml`, 8 advisories over npm-app, python-app, go-app, maven-app), written before their tool output was read (debug GHSA-gxpj after) | severity, chosen CVSS version, score and vector, fix for the installed range, CVE equal the page | all 8 equal, including urllib3 GHSA-gm62-xv2j-4w53 (CVSS 4.0 only, 8.9) and debug GHSA-gxpj-cx7g-858c (3.7, not NVD's 5.3) | PASS |
| Two paths for the publisher's vector | Grype's copy of each GHSA vector equals OSV-Scanner's | equal on npm-app, python-app, go-app, maven-app, mixed-app | PASS |

What the scanner agreement proves: Grype, OSV-Scanner and deps.dev all draw on the GitHub Advisory Database and NVD (docs.deps.dev: "the security advisories from OSV"), so agreement checks matching and parsing; the GHSA rows above are the known answer for the advisories themselves.

### Tests

`uv run pytest`: 364 passed, 1 skipped (`test_every_package`, no plugin folders until phase 3), 333 s, run alone after the last change.

Tests first: the dbcache and scanner code was written slightly ahead of their tests in this module. Every new test was then proven able to fail by break-to-prove below; four could not, and were replaced (B-023).

### Break-to-prove

48 mutations over `dbcache.py`, `scanners.py`, `identity.py`, `s3_risks.py`, `cli.py`, run with `.claude/tools/mutate_run.py`, one at a time. First pass: 41 of 45 failed their test; 4 survived (GHSA naming rank, Grype fix preference, Grype severity, highest CVSS), logged as B-023. After the new tests: all 7 re-run mutations, including one removing the B-022 fix, fail. After the owner review (B-024, D57): 11 more mutations of `choose_cvss()` and the score parsers; 3 survived (no 4.0 versus 2.0 case, a CNA test vector that sorted after NVD's, no check of OSV versions; B-023 second round), tests tightened, all 3 fail. Final: 62 of 62 mutations fail their test.

### Static checks

`uv run ruff check`: passed. `uv run ruff format --check`: 82 files already formatted. `uv run mypy guardian/ scripts/`: no issues in 28 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | tables above; goof cross-checked against both raw outputs (result 09) |
| Dead code, duplicate bodies, dynamic dispatch, docstrings (`.claude/tools/module_check.py`) | none; one duplicate test stub in `test_scanners.py` found and merged |
| Leakage | Gitleaks with our config: 0 over history, 0 over the 193 files to commit; text scan for local path parts, account names and private terms: 0 hits |
| Root cause of every finding | B-019 to B-025 in `docs/BUGS.md`, each with file and function |

### Review (ponytail-review checklist on the diff)

`.claude/skills/ponytail-review/SKILL.md` applied by hand (the skill is not loaded as a command in this session): correct, safe, holds at one-user CLI load, tested, fast, lean.

| Finding | Case | Fix |
|---|---|---|
| Prune ignored `runs/` when a run lived elsewhere | a run in a temp runs folder creating a snapshot would delete snapshots that runs in `runs/` reference | `prune()` takes several runs folders; `current()` always adds `workspace.RUNS`; test with two folders |
| A failed `grype db update` left a partial `grype/` folder | gigabytes left behind on a dropped connection | removed on failure; test writes half a database and fails |
| OSV GIT-range commit hashes as fix versions | requests GHSA-j8r2-6x86-q33q `fixed_in` included `74ea7cf7...` | B-022 |
| CVSS from different tools may be different CVSS versions | debug GHSA-gxpj-cx7g-858c: 5.3 is NVD's CVSS 3.0, 3.7 is GHSA's CVSS 3.1 | first kept as the highest score; replaced after the owner review (below) |

### Owner review (2026-11-27, REVIEW_DECISIONS R3-1 to R3-6, design v3.6)

| Point | Done |
|---|---|
| deps.dev and npm audit not independent | docs.deps.dev confirms OSV as its advisory source; GHSA lists NVD, npm advisories, PyPA, Go vulncheck, RustSec as sources; npm audit's docs did not load (unconfirmed). No deps.dev cross-check; scanner agreement named a matching and parsing check (section 11) |
| Highest CVSS is a bad rule | `Score` {tool, source, version, vector, score} for every score; D57 publisher-first choice (B-024). goof: 89 of 315 findings get a lower score than under the old rule |
| Circular expected answers | `tests/expected/ghsa-checked.toml`, 8 GHSA pages (B-025) |
| No-CVSS advisories; unknown lowers confidence | Task 3 text; tests with s4 (CLAUDE.md next step) |
| Scanner-chosen version is possible, never confirmed | s3 label tested; s4 test planned with s4 |
| Document the OSV flags | design rule 9, section 9, D58; CHANGELOG v3.6 |

### End-to-end result

`results/09-vulnerability-scan/summary.md`: run `20261127T075400Z-5590`, goof s1 to s3 ok, 315 findings, 227 advisories, all from both scanners, CVSS chosen by D57, snapshot `2026-11-27` verified.

### git

`git status --porcelain` before the commit:

```
M  README.md
M  docs/BUGS.md
M  docs/CHANGELOG.md
M  docs/CODEMAP.md
M  docs/DESIGN.md
M  docs/PHASES.md
M  docs/REVIEW_DECISIONS.md
M  docs/SAFETY.md
A  docs/verification/phase-2a.md
M  guardian/cli.py
A  guardian/core/dbcache.py
M  guardian/core/evidence.py
M  guardian/core/identity.py
M  guardian/core/models.py
M  guardian/core/scanners.py
M  guardian/steps/s2_inventory.py
A  guardian/steps/s3_risks.py
A  results/09-vulnerability-scan/summary.md
M  scripts/probe_tools.py
A  tests/contract/test_config_sweep.py
A  tests/core/test_dbcache.py
M  tests/core/test_identity.py
M  tests/core/test_scanners.py
A  tests/expected/ghsa-checked.toml
M  tests/fixtures/tool-output/osv-scanner-2.7.1/hostile-config.osv.json
M  tests/fixtures/tool-output/osv-scanner-2.7.1/maven-app.osv.json
M  tests/fixtures/tool-output/probe.json
A  tests/steps/test_db_snapshot.py
M  tests/steps/test_invariants.py
M  tests/steps/test_s2_inventory.py
A  tests/steps/test_s3_risks.py
```

No path outside the workspace changed.
