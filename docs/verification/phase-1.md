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

## Module: s2 inventory (2026-11-27)

Contents: `guardian/core/scanners.py` (Syft wrapper), `guardian/steps/s2_inventory.py`, models `Component`, `Edge`, `Gap`, `S2Result`; `record_status()` moved to `core/pipeline.py`; `guardian run` runs s1 then s2; `identity.canonical()` keeps the subpath (B-016); tests `tests/steps/test_s2_inventory.py`, `tests/core/test_scanners.py`, s2 checks in `tests/steps/test_invariants.py`.

### Stage checks (testing.md, s2), on all 9 fixtures with the real pinned Syft

| Check | Result |
|---|---|
| no `file` components | every component purl parses to its own type; CycloneDX file components only counted |
| edges only between known components | yes |
| every cited evidence id exists; raw files unchanged | evidence sha256 equals the file's sha256 after the step |
| one component per purl | yes (duplicates merged with all locations) |
| every manifest entry has a component or a gap | routed manifests without a component get a gap; entry-level coverage needs plugins (phase 3, 6), noted in the result |

### Known answers

The parser output equals the expected components, roots and edges of every fixture except the recorded Syft gaps (no PEP 621 `pyproject.toml`, no dev root edge), parsed from the real Syft 1.57.2 output in `tests/fixtures/tool-output/`.

### Tests

`uv run pytest`: 236 passed.

### Break-to-prove

14 mutations of `s2_inventory.py`, `scanners.py`, `identity.py`, `pipeline.py`; all fail their test after B-017 (the Syft wrapper's write-once check had no test of its own).

### Static checks

`uv run ruff check`, `uv run ruff format --check`: passed. `uv run mypy`: no issues in 27 source files.

### Review

End-to-end output check found B-016 (purl subpath dropped: 985 components against 987 unique purls counted independently from `raw/syft.json`). `ponytail-review`: no further findings.

### End-to-end result

`results/07-s2-inventory/summary.md`.

## Module: contract tests (2026-11-27)

Contents: `tests/contract/test_no_language_in_core.py` (AST), `test_fake_ecosystem.py` with `tests/fixtures/plugins/toyeco/` and `tests/fixtures/repos/toy-app/`, `test_plugin_runs.py` (`test_every_package`, `test_combinations`, `test_broken_package`); `test_enabled_list_limits_loading` in `tests/core/test_plugins.py`; fix B-018 in `guardian/steps/s2_inventory.py`.

| DESIGN.md section 11 contract test | Phase 1 state |
|---|---|
| `test_no_language_in_core` | passes on every module of `core/`, `steps/`; a planted `"npm"` literal in core fails it |
| `test_fake_ecosystem` | passes: toyeco routed by s1, its components added in s2, `toy.json` recorded as a gap |
| `test_broken_package` | passes: a load failure and a raising hook are both reported, s1 and s2 finish ok |
| `test_every_package` | skipped with reason: no plugin folders until phase 3 |
| `test_combinations` | runs the one combination that exists (no plugins); grows with phases 3 and 6 |
| `test_config_sanity` | passes (core foundation) |
| `test_only_http_approves`, `test_secret_never_stored`, `test_scores_unchanged_by_agents`, `test_config_sweep` | built in the phases that add approvals (5), secrets (2b), agents (4), scanners (2a) |

Break-to-prove: 5 mutations; 4 fail their test; `test_combinations` cannot fail while only the empty combination exists, so the `enabled` filter it relies on got its own unit test, which fails under the mutation.

`uv run pytest`: 264 passed, 1 skipped (`test_every_package`, no plugin folders).

## Phase 1 "done when" (2026-11-27)

| Check | Expected | Actual | Result |
|---|---|---|---|
| An SBOM for every fixture with no plugin folders | `raw/syft.json` and `raw/sbom.cdx.json` for all 9 fixtures, s1 and s2 ok | 9 of 9, all ok (`results/08-contract-tests/raw/done-when.txt`) | PASS |
| Graph edges where Syft provides them | edge count equals the expected Syft edges per fixture | npm-app 4 = 4 (dev root edge is the recorded Syft gap), mixed-app 1, maven-app 1, hostile-config 1, others 0 | PASS |
| Contract tests for phase 1 | pass | see table above | PASS |
| End to end on the test target | s1 and s2 ok | 987 components, 3,213 edges, unchanged after B-018 | PASS |
