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
