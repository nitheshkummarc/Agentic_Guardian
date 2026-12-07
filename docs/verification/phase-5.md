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

## Module: approval API (2026-12-07)

Contents: `guardian/api/app.py` (FastAPI app, Host allow-list), `guardian/api/routes_approval.py` (A1, A2, the only approval writer), `guardian/steps/gate_a.py` (conflicts, standing decisions, sets, `set_hash`), hook `PackageType.refresh_lock`, models `Decision`, `Approval`, `Approvals`, `Relock`, `SetPlan`, `PlanSet`, `guardian ui`, fastapi 0.165.2 and uvicorn 0.55.0 (D71), the Gate A stage invariant. Design v3.14.

### Probe before code

| Probe | Result |
|---|---|
| PyPI JSON for fastapi, uvicorn, starlette (2026-12-07) | fastapi 0.165.2 (MIT), uvicorn 0.55.0 (BSD-3-Clause), starlette 1.10.0; all `requires_python >=3.11`. `uv tree`: fastapi also pulls `opentelemetry-api` 1.46.1 (API only) |
| Starlette routing of `%2F` in a path parameter | decoded before routing: `/runs/..%2Fx/gates` matches no route (404 from the router); ids without a slash (`notarun`, `%2E%2E`) do reach the handlers (B-060) |
| TestClient with a non-JSON body | 422, nothing recorded |

### Tests (DESIGN.md sections 3 Task 4, 9, 11)

| Promise | Test | Result |
|---|---|---|
| A1 by `plan_hash` with a name and an audit event; changed hash refused; names required; latest decision stands; approval lapses when the plan changes | `steps/test_gates.py` (A1 tests) | PASS |
| A2 by `set_hash`; set holds approved edits, one relock, files and diff; wrong hash, edited file, withdrawn A1, unprepared lockfile refused; sets numbered and write-once; failures recorded as statuses | `steps/test_gates.py` (A2 tests, `test_set_hash_covers_plans_patch_files_and_flags`) | PASS |
| Ids that are not run or set ids, foreign Host, non-JSON bodies | `::test_unknown_or_malformed_ids_are_404`, `::test_only_local_hosts_and_json_bodies_are_served` | PASS |
| Conflicts (D16): same package flagged, one file not; only one of two approved | `steps/test_conflict.py` (6 tests) | PASS |
| Manual plans acknowledged only, never approved, never in a set | `steps/test_manual_plans.py` (5 tests) | PASS |
| Only `routes_approval.py` records approvals (design rule 6) | `contract/test_only_http_approves.py` (AST scan with planted writers, behaviour) | PASS |
| A1, A2 stage invariant on all 9 fixtures | `steps/test_invariants.py::test_gate_a_invariants` (stale hash and manual approve refused over HTTP, no set without approvals, nothing written) | PASS |

### Break-to-prove

33 mutations over every refusal in the routes, the Host check, name and extra-field checks, the audit write, standing decisions, the approval hash match, both conflict branches, each `set_hash` field, set status rules, numbering, the throwaway copy and the stored-file hash. First pass 27 of 32 (B-060); after tightening 32 of 32, plus the B-061 mutation: 33 of 33.

### Static checks and suite

| Check | Result |
|---|---|
| `uv run ruff check guardian tests`, `ruff format --check` | clean |
| `uv run mypy guardian/` | no issues in 64 source files |
| `uv run pytest` | 916 passed (525 s); one warning from Starlette's test client (`httpx2` suggested), not from our code |

### Full module check (workflow 7b)

| Check | Result |
|---|---|
| Each output | goof: `GET /gates` read against `steps/plans.json` (102 plans, hashes equal); on the copy, `approvals.json`, `audit.jsonl` (chain intact), `raw/sets/A0001/set.json`, `patch.diff` and `files/package.json` opened: the diff is exactly the four approved plans' edits |
| Each test | promise docstrings; no network; break-to-prove above |
| Dead and duplicate code | no duplicates; new candidates are FastAPI route handlers and the pydantic validator (called by the framework through decorators), plus the known pytest and HTMLParser hooks |
| Leakage | Gitleaks over the files to commit: 0; over history: 1 (the known B-038 placeholder). Text scan: 0 hits in 300 files |
| Root cause | B-059 (`contract/test_only_http_approves._approval_writes`), B-060 (five tests), B-061 (`api/app.py` `LOCAL_HOSTS`) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| Test host name in production config | `testserver` accepted by the Host check | B-061 |
| A plugin error in `apply` would surface as HTTP 500 | a plugin raising anything but `EditError` | `apply` through `pipeline.safe()` (design rule 5), `edit_failed` with the error |
| Approval readable but lapsing silently | plan re-planned after approval | approval holds for its `plan_hash` only; test added |

Checked with no finding: decisions are written under one lock (FastAPI runs sync routes in threads); a set build holds that lock while relocking, acceptable for one local user; no path from the URL reaches the disk without the id patterns; the server binds 127.0.0.1 only.

### End-to-end result

`results/18-approval-api/summary.md`: on the real goof run read and refusals only (stale hash 409, foreign Host 400, empty set 409, no `approvals.json`); on a copy the full flow (4 A1 approvals, manual approve refused, acknowledge, set A0001 `lockfile_not_prepared`, A2 approve refused, A2 reject recorded, audit chain intact).

### git

`git status --porcelain` before the commit: `README.md`, `docs/` (BUGS, CHANGELOG, CODEMAP, DESIGN, verification/phase-5), `guardian/cli.py`, `guardian/core/base.py`, `guardian/core/models.py`, `guardian/api/` (`__init__.py`, `app.py`, `routes_approval.py`), `guardian/steps/gate_a.py`, `pyproject.toml`, `uv.lock`, `requirements.txt`, `results/18-approval-api/summary.md`, tests (`steps/test_gates.py`, `steps/test_conflict.py`, `steps/test_manual_plans.py`, `steps/gates_helpers.py`, `steps/test_invariants.py`, `contract/test_only_http_approves.py`). No path outside the workspace changed.
