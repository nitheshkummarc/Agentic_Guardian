# Phase 5 verification record

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (`tools/tools.lock`). Windows 11, Python 3.11.6. Tests scan with the database snapshot `2026-11-27` (pinned in `tests/conftest.py`); the goof runs used `2026-12-06`. Docker is not installed (owner decision 2026-12-07: build phase 5 without it; every live sandbox check is `not_run` with "Docker not installed").

## Module: remediation (2026-12-07)

Contents: `guardian/core/edits.py` (`json_set`, `replace_line`), `guardian/steps/s5_plans.py` (plans, `plan_hash`, lowest fix), `guardian/packages/npm/remedy.py` (`plan_fix`, semver `version_key`), hooks `PackageType.plan_fix` and `PackageType.apply` in `core/base.py`, `Npm.plan_fix` and `Npm.version_key`, models `Edit`, `Fix`, `Plan`, `PlansResult`, the plans step in `guardian run`, the plans stage invariant. Design v3.14.

### Probe before code

| Probe | Result |
|---|---|
| OSV API `https://api.osv.dev/v1/vulns/<id>` for the 15 npm-app advisories (2026-12-07) | fixed events: debug 2.6.9 (and 3.1.0, 3.2.7, 4.3.1 on other lines); lodash highest needed 4.18.0 (GHSA-r5fr-rjxr-66jc); minimist 1.2.3 and 1.2.6; lodahs none (GHSA-hm6q-r2jc-cpqh, MAL-2025-25502). Written to `tests/expected/npm-app.toml` `[[plans]]` with sources |
| goof s3 `fixed_in` for glob, uuid, mongodb, qs, mongoose | each value reported by both Grype and OSV-Scanner on snapshot `2026-12-06` (glob 7.1.x: only fix 14.0.6, GHSA-c6wh-w8c3-cv3g; uuid 3.3.2: 11.1.1, GHSA-w5hq-g745-h8pq); plans follow the tools' data |
| Prerelease fixed versions in stored runs | one: express-fileupload `1.1.6-alpha.6` (led to B-057) |

### Tests (DESIGN.md sections 3 Task 4, 11)

| Promise | Test | Result |
|---|---|---|
| Lowest version fixing every fixable advisory, from OSV known answers | `steps/test_s5_plans.py::test_lowest_fix_equals_the_osv_known_answers`, `::test_a_later_fix_in_the_same_major_means_still_affected`, `::test_never_a_downgrade_and_none_when_no_version_fixes_all` | PASS |
| One plan per package; advisories without a fix listed; manual reasons | `::test_one_plan_per_package_across_versions_and_advisories`, `::test_advisories_without_a_fix_are_listed_and_alone_give_a_manual_plan`, `::test_plugin_manual_reason_failure_and_missing_plugin_give_manual_plans` | PASS |
| Secrets get manual plans only (design rule 8) | `::test_each_secret_gets_a_manual_plan_never_an_edit` | PASS |
| `plan_hash` covers intent only | `::test_plan_hash_covers_intent_and_nothing_else` | PASS |
| npm-app plans equal known answers | `::test_npm_app_plans_equal_known_answers` (debug 2.6.9, lodash 4.18.0, minimist 1.2.6, lodahs manual "no published fix") | PASS |
| Step file, status, not_run | `::test_plans_step_file_round_trips_and_records_status`, `::test_plans_not_run_without_s3_results` | PASS |
| npm edits: prefix kept, overrides, `"$name"`, safe direct untouched (B-054), v1 lockfile, manual specs | `packages/npm/test_remedy.py` (9 tests) | PASS |
| Semver order (B-057) | `::test_version_key_follows_semver_precedence` (semver.org section 11), `::test_a_prerelease_fix_never_stands_in_for_its_release` | PASS |
| Edits apply exactly and refuse stale or escaping edits | `core/test_edits.py` (13 tests: indent, tab, one line, CRLF, stale value, appeared key, non-object parent, traversal, absolute path) | PASS |
| Stage invariant on all 9 fixtures | `steps/test_invariants.py::test_plans_invariants`: every vulnerability and secret in exactly one plan, hashes recompute, manual plans have a reason | PASS |

### Break-to-prove

43 mutations (`.claude/tools/mutate_run.py`): every refusal and format rule in `core/edits.py`, the target rule, grouping, major flag, manual branches, secret plans, each `plan_hash` field, step status, every `remedy.py` branch, the npm hooks and `PackageType.apply`. First pass 36 of 38 caught (B-056: a test without an edits-plus-reason case; one mutation mapped to a test that could not see it). After tightening, 38 of 38; with the B-057 and B-058 fixes, 43 of 43.

### Static checks and suite

| Check | Result |
|---|---|
| `uv run ruff check guardian tests`, `ruff format --check` | clean |
| `uv run mypy guardian/` | no issues in 60 source files |
| `uv run pytest` | first run: 869 passed, 2 failed (B-055, fixed); after B-054 to B-058: 875 passed, 0 failed (299.6 s) |

### Full module check (workflow 7b)

| Check | Result |
|---|---|
| Each output | goof `steps/plans.json` opened plan by plan: the 6 manual reasons, all 39 major plans and every direct-spec edit compared with `steps/s3.json` `fixed_in` and goof's `package.json`. Found B-054 (mongodb `^3.5.9` lowered to `^3.1.13`) |
| Each test | promise docstrings; no network (conftest guard; OSV answers recorded in `tests/expected/`); break-to-prove above |
| Dead and duplicate code | none new (the 4 candidates are pytest and HTMLParser hooks); `toml_set` not built (no v1 plan edits TOML; listed in `docs/PHASES.md` Deferred) |
| Dynamic dispatch | `edits.APPLY` is a typed table keyed by the `Edit.kind` literal |
| Leakage | Gitleaks over the files to commit: 0; over history: 1 (the known B-038 placeholder). Text scan: 0 hits in 288 files |
| Root cause | B-054 (`npm/remedy.py` `plan_fix`), B-055 (two CLI test stubs), B-056 (two tests), B-057 (npm `version_key` missing), B-058 (`s5_plans._secret_plan`, `edits._indent`) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| Prerelease chosen over its release | fixes `1.1.6-alpha.6` and `1.1.6` gave `1.1.6-alpha.6` | B-057 |
| History-only secret told to edit a file | secret in history only, no file at HEAD | B-058 |
| One-line JSON re-indented | minified `package.json`: whole file in the diff | B-058 |

Checked with no finding: plans read no agent output (R8: only s3, s2 and the plugin); edit paths cannot leave the project; a plugin failure stays local (`safe()`); `0.x` minor bumps are not flagged major (first version part only, as DESIGN.md Task 4 says "major version").

### End-to-end result

`results/17-remediation/summary.md`, run `20261206T192402Z-8270`: plans `ok`, 102 plans (96 actionable, 6 manual), 39 major, 17 direct edits and 82 overrides in `package.json`; s1 to s4 counts equal result 15. Five targets equal an independent OSV API recomputation. The first run `20261206T191515Z-9400` showed B-054 (mongodb); after the fix only that plan changed.

### git

`git status --porcelain` before the commit: `README.md`, `docs/` (BUGS, CHANGELOG, CODEMAP, DESIGN, PHASES, verification/phase-5), `guardian/cli.py`, `guardian/core/base.py`, `guardian/core/models.py`, `guardian/core/edits.py`, `guardian/packages/npm/__init__.py`, `guardian/packages/npm/remedy.py`, `guardian/steps/s5_plans.py`, `results/17-remediation/summary.md`, `tests/expected/npm-app.toml`, tests (`core/test_edits.py`, `packages/npm/test_remedy.py`, `steps/test_s5_plans.py`, `steps/test_invariants.py`, `steps/test_s3_risks.py`, `steps/test_s4_prioritise.py`). No path outside the workspace changed.
