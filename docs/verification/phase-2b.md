# Phase 2b verification record

Phase 2b builds the Gitleaks wrapper, `core/redact.py`, `rules/`, and the `secret` and `signal` kinds (DESIGN.md section 12). Modules in order: leaks, signals.

Tool versions: gitleaks 8.30.1 (`tools/tools.lock`), with syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1 for the full runs. Windows 11, Python 3.11.6.

## Module: leaks (2026-11-27)

Contents: `guardian/core/redact.py` (new); in `guardian/core/scanners.py`: `GITLEAKS_FIELDS` (moved from `scripts/probe_tools.py`, which now imports it), `gitleaks()`, `Leak`, `gitleaks_findings()`; `head_tree()`, `commit_count()`, `tracked_paths()`, `added_paths()`, `show_head()` in `guardian/core/gitops.py`; `guardian/rules/` (new: `files.py`, `secret_severity.toml`); `leaks()` and helpers in `guardian/steps/s3_risks.py` (s3 now runs the vulnerability half and the leak half and combines their status); `score_secret()` in `guardian/steps/s4_prioritise.py`; a secrets section in `guardian/core/report.py`; models `Secret`, `SecretFinding`, `S3Result.secrets`, `Priority.kind` with `secret`. Tests: `tests/core/test_redact.py`, `tests/rules/test_files.py`, `tests/steps/test_s3_leaks.py`, `tests/steps/test_s4_secret.py`, `tests/contract/test_secret_never_stored.py`, Gitleaks cases in `tests/core/test_scanners.py`, a HEAD-cloud-key case in `tests/steps/test_band_calibration.py`, a secrets case in `tests/steps/test_s8_report.py`, secret checks in `tests/steps/test_invariants.py`.

### Owner decisions (design v3.8)

| Question | Answer | Where |
|---|---|---|
| Secret exploitability | prior 0.6, graded unknown (live verification is off, D7) | Task 3, section 10, D60 |
| Secret severity numbers | labels at the vuln midpoints, `[score.kinds.secret.label_severity]` | Task 3, section 10 |
| Secret fix availability | 1.0, heuristic (rotation, manual plan) | Task 3 |
| What "never under runs/<id>/" covers | every file Guardian writes; `src/` and `base/` are the analysed copies | Task 2b, section 11 |

### Probes before code (Gitleaks 8.30.1 on a freshly built planted-secrets)

| Question | Answer |
|---|---|
| Our command on a no-checkout clone | 6 findings, all planted file secrets, incl. the history-only key; stderr holds no planted value |
| Commit messages | not scanned (known gap, phase 0) |
| `--log-opts=--max-count=2` | 0 findings: older commits are skipped although their secrets are still at HEAD (B-031) |
| Decoding | `--max-decode-depth` default 5 (DESIGN said off; B-031); same 6 findings with 0 |
| Dir mode paths | `File` and `Fingerprint` carry the absolute scan path with forward slashes; an absolute entry in a root `.gitleaksignore` hides the finding, a relative one does not |

### Known answers

| Check | Expected (`tests/expected/*.toml`) | Actual | Result |
|---|---|---|---|
| planted-secrets file secrets | 6, at their file and line, HEAD or history as planted, test file flagged | 6 of 6, `at_head` and `test_or_docs` as planted | PASS |
| planted-secrets commit-message secret | known gap | not reported | PASS (gap) |
| planted-secrets `[[files]]` | `.env` (HEAD), `deploy/id_rsa` (history only) | both, from `rules/files.py` | PASS |
| hostile-config secrets hidden by `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` | 3 | 3 of 3, in history mode and in HEAD-only mode | PASS |
| Vendor prefixes from the real planted values | AKIA, ghp_, xoxb-, -----BEGIN | equal | PASS |
| Planted values in any file Guardian writes (contract) | none | none, in planted-secrets and hostile-config, after s1 to s8 | PASS |
| Band calibration: HEAD cloud key | at least High | Critical (90) | PASS |

### Tests

All tests, run alone, in two runs after the last code change: `uv run pytest --ignore=tests/steps/test_invariants.py` 528 passed, 1 skipped (`test_every_package`, phase 3); `uv run pytest tests/steps/test_invariants.py` 53 passed (s1 to s8 on all 9 fixtures, live s3). A first full run gave 2 failed, 579 passed: the s4 stage check still expected one priority per vulnerability only (B-032), fixed before these runs. Tests were written first and failed on the missing `Secret` model and modules.

### Break-to-prove

40 mutations over `redact.py`, `scanners.py`, `gitops.py`, `rules/files.py`, `s3_risks.py`, `s4_prioritise.py` and `report.py`. Before the fixes, 34 of 40 failed their test. The 6 survivors were weak tests (B-030), now tightened. Final: 40 of 40.

### Static checks

`uv run ruff check guardian tests scripts`: passed. `uv run ruff format --check`: 79 files already formatted. `uv run mypy guardian/`: no issues in 33 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | tables above; goof (result 12): 0 secrets, confirmed by a plain Gitleaks run on a separate clone (0) and by hand: no `.env` or key file ever added, no Dockerfile `ARG`/`ENV`, both workflow tokens are `${{ secrets.SNYK_TOKEN }}` references |
| Dead code, duplicate bodies, dynamic dispatch, docstrings | one duplicate test helper (`factor`) merged; three `HTMLParser` hooks are false positives |
| Leakage | Gitleaks with our config: 0 over history, 0 over the 216 files to commit; text scan: 0 hits |
| Root cause of every finding | B-030 (weak tests), B-031 (DESIGN Task 2b assumptions, fixed in `_plan()` and v3.8), B-032 (stale s4 stage check) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| Allow-list kept twice | `scripts/probe_tools.py` had its own copy of the Gitleaks fields | one `scanners.GITLEAKS_FIELDS` |
| History cap hid HEAD secrets | a repo with more commits than `max_history_commits` | HEAD scan added (B-031) |
| `GITLEAKS_*` variables | an inherited `GITLEAKS_CONFIG` would replace our config | `env={}` on the Gitleaks call (proc's clean env), asserted in the test |

Checked with no finding: the secret value lives only inside `gitleaks_findings()` and the `at_head` callback; the scan clone and HEAD tree are deleted in a `finally`; stderr goes into notes only as a 300-character tail, and no planted value was seen there.

### End-to-end result

`results/12-leaks/summary.md`: goof run `20261127T114740Z-b101`, Gitleaks over 113 commits, 0 secrets (confirmed by a plain Gitleaks run and by hand); the same CLI on a built planted-secrets fixture (run `20261127T114830Z-ca28`): 8 secrets, all planted files and file secrets found, scores equal to hand arithmetic, no planted value in any of the 17 written files.

## Module: signals (2026-11-27)

Contents: `guardian/rules/docker.py`, `guardian/rules/ci.py`, `guardian/rules/rules.toml` (new); `signals()` and `_head_files()` in `guardian/steps/s3_risks.py`; `score_signal()` in `guardian/steps/s4_prioritise.py`; a Signals section in `guardian/core/report.py`; models `Signal`, `SignalFinding`, `S3Result.signals`, `Priority.kind` with `signal`; `files.is_dockerfile()` made public for reuse. Tests: `tests/rules/test_signals.py`, `tests/steps/test_signals_steps.py`, the CI case in `tests/steps/test_band_calibration.py`, signal ids in the s4 stage check.

Values: DESIGN Task 3 fixes the signal formula, the exploitability values (attack pattern 0.6, hygiene 0.3), reachability (CI and Dockerfile 1.0), exposure (CI 1.0, container 0.6) and fix availability (1.0 when pinning, removing or restricting is possible); the per-rule base severities live in `rules/rules.toml` as DESIGN says (judgement values, shown with every score): latest tag 0.3, pipe to shell 0.6, unpinned third-party action 0.4. No owner question was needed.

### Known answers (`tests/expected/mixed-app.toml`, 5 planted signals)

| Planted | Rule | Result |
|---|---|---|
| Dockerfile line 1, `FROM node:latest` | `docker-latest-tag` | found |
| Dockerfile line 2, curl piped to sh | `docker-curl-pipe-shell` | found |
| Dockerfile line 5, `npm install` | plugin `build_file_signals` (design rule 1) | not produced by `rules/`, tested; deferred to the npm plugin, phase 3 |
| ci.yml line 8, `example-org/deploy-action@v1` | `ci-unpinned-action` | found; line 7 `actions/checkout@v4` (first party) correctly not |
| ci.yml line 9, curl piped to bash | `ci-curl-pipe-shell` | found |

Band calibration "an unpinned third-party CI action scores Medium": 61.5, Medium, PASS.

### Tests

`uv run pytest`: 617 passed, 1 skipped (`test_every_package`, phase 3), 438 s, run alone after the last change (2026-12-06; the run started on 2026-11-27 was cut off by the session ending). Tests were written first and failed on the missing `rules.docker`, `rules.ci` and `Signal`.

### Break-to-prove

25 mutations over `rules/docker.py`, `rules/ci.py`, the s3 signals code, `score_signal()` and the report section: 24 of 25 failed their test first; the survivor (the digest check, B-033) now fails too. Final: 25 of 25. The line-copy mutation was re-run after the B-034 test change: fails.

### Static checks

`uv run ruff check guardian tests scripts`: passed. `uv run ruff format --check`: 83 files already formatted. `uv run mypy guardian/`: no issues in 35 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | mixed-app 4 of 4 `rules/` signals (table above); goof 2 signals, checked by hand against every `uses:` and `FROM` line (result 13) |
| Dead code, duplicate bodies, dynamic dispatch, docstrings | none; the duplicated HEAD-file listing in `_secrets()` and `signals()` merged into `_head_files()` |
| Leakage | Gitleaks with our config: 0 over history; over the 224 files to commit first 1 (`curl-auth-header` on a made-up header in `tests/rules/test_signals.py`, B-034), 0 after the fix; text scan: 0 hits |
| Root cause of every finding | B-033 (`docker._untagged()`), B-034 (`test_signals.py` test text) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| A signal could copy a token | a `RUN curl -H "Authorization: ..." | sh` line copied into `detail` would store the token | details name only the tools (`curl | sh`) or the action ref; tested |
| HEAD files read twice | Dockerfiles and workflows listed and read by both the leak rules and the signal rules | `_head_files()` |
| Digest-pinned `latest` | `FROM node:latest@sha256:...` is pinned | tag read without the digest (B-033) |

### End-to-end result

`results/13-signals/summary.md`: goof run `20261127T115657Z-2004`, 2 signals (`snyk/actions/setup@master` in two workflows), 61.5 each (Medium), 317 findings scored in all.

## Phase 2b audit (ponytail-audit, end of phase, skills.md)

What this repo does: Supply Guardian analyses a repository given on the command line: it inventories packages (Syft), finds known vulnerabilities (Grype, OSV-Scanner), committed secrets (Gitleaks and file rules) and Dockerfile and CI signals, scores each with explained factors, and writes an HTML and JSON report. Load assumed: one person running the CLI on one repo at a time.

Read for this audit: `guardian/cli.py`, `guardian/core/` (all but `sandbox.py`, phase 5), `guardian/steps/s1` to `s4` and `s8`, `guardian/rules/`, the tests of phases 2a and 2b, `config/`. Not read again: the phase 0 setup scripts and fixtures builder (unchanged since their audits).

| Group | Finding | Case | Action |
|---|---|---|---|
| Must fix | none | | |
| Should fix | Duplicated HEAD-file listing and reading | see review above | fixed (`_head_files()`) |
| Should fix | A made-up credential in a test tripped the leak scan | B-034 | fixed |
| Nice to have | `.cache/intel/` day folders are never pruned | about 2 MB a day | `shortcut:` comment, listed in `docs/PHASES.md` Deferred |
| Nice to have | Dockerfiles and workflows are read whole | a 300 MB file named `Dockerfile` (the intake cap) is read into memory once | left: bounded by `[sources] max_mb`; revisit if a cap per file is needed |
| Nice to have | `report.html` grows with findings | 1.3 MB for 317 findings on goof | left: one self-contained file is the design (frontend.md) |

## Phase 2b done when (DESIGN.md section 12): "planted secrets found, reduced to allow-listed fields, absent from the run folder; band calibration passes"

| Check | Expected | Actual | Result |
|---|---|---|---|
| Planted secrets found | the 6 file secrets and 2 planted files of planted-secrets; the 3 hidden secrets of hostile-config | 6 of 6 and 2 of 2 (`test_planted_file_secrets_are_all_found_with_where`, `test_file_rules_add_env_and_key_files_and_skip_lines_gitleaks_found`); 3 of 3 (`test_hostile_configs_hide_no_secret`); the CLI on planted-secrets: 8 secrets (result 12). The commit-message secret is a known Gitleaks gap (SAFETY.md) | PASS |
| Reduced to allow-listed fields | `raw/gitleaks.json` keys within the allow-list; only a vendor prefix kept | `test_raw_gitleaks_output_holds_only_allow_listed_fields`, `test_gitleaks_findings_keep_only_allow_listed_fields`, `test_unknown_gitleaks_field_is_dropped`; CLI run fields: Commit, Date, Description, EndColumn, EndLine, Entropy, File, Fingerprint, RuleID, StartColumn, StartLine, Tags | PASS |
| Absent from the run folder | no planted value in any file Guardian writes (`src/` and `base/` are the analysed copies, D60 answers) | `contract/test_secret_never_stored` on planted-secrets and hostile-config after s1 to s8; the CLI run: 0 hits in 17 written files | PASS |
| Band calibration | HEAD cloud key at least High; reachable KEV Critical; dev-only low-EPSS at most Medium; unpinned third-party CI action Medium | `tests/steps/test_band_calibration.py`: 4 of 4 (Critical 90, Critical, Medium 64.6, Medium 61.5) | PASS |

Phase 2b is done.
