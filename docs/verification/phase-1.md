# Phase 1 verification record

Phase 1 builds the core, s1 intake, s2 inventory and the contract tests (DESIGN.md section 12). Phase "done when": an SBOM for every fixture with no plugin folders; graph edges where Syft provides them. Written per module, completed at the end of the phase.

Environment: Windows 11, Python 3.11.6, uv 0.13.7, git 2.55; tools as in phase 0.

## Module: core foundation (2026-11-27)

Contents: `config/guardian.toml` (DESIGN.md section 10 verbatim), `guardian/core/` `models.py`, `config.py`, `identity.py`, `evidence.py`, `audit.py`, `safety.py`, `base.py`, `plugins.py`, `pipeline.py` (`safe()`), `context.py`, `gitops.py`, run folder in `workspace.py`; empty `guardian/packages/`. `proc.py` and `http.py` were built in phase 0 (tools module).

### Tests

`uv run pytest`: 182 passed (81 new): `tests/core/test_config.py`, `test_identity.py`, `test_evidence_audit.py`, `test_safety.py`, `test_run_folder.py`, `test_plugins.py`, `test_gitops.py`, `tests/contract/test_config_sanity.py`.

| Promise (DESIGN.md section 11) | Test |
|---|---|
| each weight table sums to 100; every table holds one kind of value | `contract/test_config_sanity` |
| git URL allow-list | `test_safety::test_allowed_git_urls`, `test_refused_git_urls` (http, ssh, file, other host, look-alike host, credentials, port, traversal, option-like path) |
| safe unzip | escaping names, symlink members, size cap counted on real bytes, file-count cap |
| purl and name rules | `test_identity` |
| audit chain | edited and deleted events detected at the right line |
| broken plugin reported, run continues; conflict at equal priority | `test_plugins` |
| snapshot history, ref, shallow, plain folder; scan clone without working files; repo symlinks never followed | `test_gitops` |

### Break-to-prove

37 mutations of `guardian/core/` and `config/guardian.toml`, one at a time; each named test failed. Three survivors on the first pass were traced: two weak tests (B-014: symlink test on Windows, bad-purl test) tightened; one mutation was mine (the audit chain still broke another way) and was replaced by a real weakening, which the test catches. Found on the way: B-013 (symlink setting not kept for the checkout of a ref).

### Static checks

`uv run ruff check`, `uv run ruff format --check`: passed. `uv run mypy`: no issues in 23 source files.

### Review

`ponytail-review`: one docstring that described behaviour the code does not have (`_copy_folder` "skips .git"), corrected. Noted, not changed: `audit.append()` rereads the log per event (fine at the expected few hundred events per run); `safe_unzip()` leaves partial files in the run folder when a cap stops it (the step is marked failed).

### End-to-end result

`results/05-core-foundation/summary.md`.

## Module: s1 intake (2026-11-27)

Contents: `guardian/steps/s1_intake.py`, models `Source`, `ManifestFile`, `Conflict`, `S1Result`, `RunMeta`; `Run.write_json()`; `RouteConflict` carries the plugin names; `guardian run` in `guardian/cli.py`; `tests/steps/test_s1_intake.py`, `tests/steps/test_invariants.py` (s1 checks on all 9 fixtures).

### Stage checks (testing.md, s1)

| Check | Result |
|---|---|
| consent recorded before any fetch | audit event order on every fixture; blank consent and disallowed URLs stop before a run folder exists |
| every manifest found is routed to a plugin or recorded | routed with a plugin; conflicts recorded, not raised; no plugins gives an explicit note |
| files walked equal git's file list | `files_seen` = `git ls-files` count on every fixture (two paths) |

### Tests

`uv run pytest`: 206 passed (24 new).

### Break-to-prove

14 mutations of `guardian/steps/s1_intake.py` and `guardian/cli.py`; all fail their test after B-015 (four survivors on the first pass: `.git` walked, history note dropped, zip commit guessed, run.json status fixed to ok).

### Static checks

`uv run ruff check`, `uv run ruff format --check`: passed. `uv run mypy`: no issues in 25 source files.

### Review

`ponytail-review`: `run.json` `created` was the time s1 finished, not the run start; now taken from the run id. A new `Run.write_json()` bug (temp name built from a path with `steps/`) was caught by the first test run.

### End-to-end result

`results/06-s1-intake/summary.md`.
