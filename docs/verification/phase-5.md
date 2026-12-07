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

## Module: sandbox (2026-12-07)

Contents: `guardian/core/sandbox.py` (`Box`, `BoxResult`, `docker_cmd`, `run_box`), `guardian/steps/s6_sandbox.py` (verdict, comparison, apply, install and tests, retries, rescan, `validate`, `not_run`), `guardian/packages/npm/sandbox.py` (`.npmrc` moved aside, relock, test plans), hooks `PackageType.test_plan` and `SandboxPlan`, `Npm.refresh_lock`, `Npm.test_plan`, models `Verdict`, `S6Check`, `S6Result`, set notes carry relock findings, the report's s6 line, `guardian step s6`, s6 `not_run` with its reason on every `guardian run`. Docker is not installed: every live sandbox check is `not_run` ("Docker not installed").

### Probe before code

| Probe | Result |
|---|---|
| `docker` on PATH | absent; `guardian doctor` reports it (phase 0) |
| `tools/tools.lock` images | `node:22-bookworm-slim@sha256:d20a7b8b...`, `python:3.11-slim-bookworm@sha256:0f6686dd...` (linux/amd64, 2026-11-27) |
| goof `package.json` scripts | `build` (browserify), `test` (`snyk test`: needs network and an account, so a live s6 test check fails honestly) |
| Scanners from `core/proc.py`'s empty working dir with a relative path | OSV-Scanner exit 127, Syft exit 1 (B-063) |

### Tests (DESIGN.md sections 3 Task 5, 9, 11)

| Promise | Test | Result |
|---|---|---|
| Every hardening flag, no socket, digest from tools.lock, network off unless asked, `/work` only | `core/test_sandbox_cmd.py` (8 tests, 14 cases) | PASS |
| No Docker is not_run; exit 0 pass, command failure fail, docker run error 125 and a failed start not_run, timeout fail | `core/test_sandbox_cmd.py::test_no_docker_cli_is_not_run_never_a_pass`, `::test_exit_codes_map_to_check_states` | PASS |
| Verdict rules FAILED, PARTIAL, VERIFIED | `steps/test_s6_sandbox.py::test_verdict_rules` (6 cases) | PASS |
| Fixed only when a reporting tool ran after (D21) | `::test_fixed_only_when_a_tool_that_reported_it_ran_after` | PASS |
| s6 refuses an unapproved or rejected set | `::test_s6_refuses_a_set_not_approved_at_a2` | PASS |
| s6 refuses a set changed after A2; installs the A2 lockfile byte for byte | `steps/test_set_hash.py` (2 tests) | PASS |
| A lockfile out of sync makes `npm ci` fail: install fail, FAILED | `steps/test_lockfile_mismatch.py` (npm's message scripted through the real `docker_cmd`) | PASS |
| s6 reads s3's snapshot; a missing one is not_run, never another | `steps/test_db_snapshot.py::test_rescan_never_uses_another_snapshot` | PASS |
| No Docker: PARTIAL; scripted Docker and a clean rescan: VERIFIED; targeted advisory left: FAILED; failed install skips tests; retries name the culprit, never VERIFIED; CLI prints and refreshes the report | `steps/test_s6_sandbox.py` (remaining tests) | PASS |
| Hostile `.npmrc` moved aside and recorded, token never kept; relock flags; no-Docker relock not_run; set notes carry findings; test plans | `steps/test_relock_isolation.py` (7 tests) | PASS |
| Relative copy path resolved before scanning (B-063) | `::test_rescan_hands_scanners_an_absolute_folder` | PASS |

### Break-to-prove

41 mutations over each hardening flag, the network switch, the digest, the socket refusal, `/work` confinement, the exit-code map, the verdict rules, the comparison, both refusals, the byte check, install-failure skipping, the targeted rescan, the snapshot rule, the status map, test-network flags, `.npmrc` moving, relock flags, the default-test rule, relock statuses, the npm hooks, the set notes, the retries and B-063. First pass 2 survived (B-062); after fixes 41 of 41.

### Static checks and suite

| Check | Result |
|---|---|
| `uv run ruff check guardian tests`, `ruff format --check` | clean |
| `uv run mypy guardian/` | no issues in 66 source files |
| `uv run pytest` | 957 passed (409 s) |

### Full module check (workflow 7b)

| Check | Result |
|---|---|
| Each output | goof `steps/s6.json` (not_run with the reason) and the report's s6 line; on the scripted copy all 20 recorded `docker run` commands read flag by flag, `s6-scripted.json` checks and comparison against `steps/s3.json` (36 targeted findings still reported, 324 of 324 remaining: the scripted relock left the lockfile as it was) |
| Each test | promise docstrings; no network; no Docker call in any test (scripted runners only) |
| Dead and duplicate code | none new (candidates are the FastAPI handlers, the pydantic validator and the known pytest and HTMLParser hooks); `run_plan` and the retries share `install_and_test` |
| Leakage | Gitleaks over the files to commit: 0; over history: 1 (the known B-038 placeholder). Text scan: 0 hits in 308 files; `summary.md` names the mount source as `<the throwaway copy>`, not a local path |
| Root cause | B-062 (two tests, `npm/sandbox.move_npmrc` skip removed), B-063 (`s6_sandbox.rescan`) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| A retry could read VERIFIED without a rescan | one plan alone installs and tests clean | retries add `rescan not_run`, so they are PARTIAL at best |
| Task 5 retries were missing | a FAILED set with several plans gave no culprit | `retry_each` (per-plan lockfile, never shipped) |
| docker run's own failures counted as the command's | image not pulled (`--pull never`) exits 125 | `not_run` with docker's message |
| `node_modules` skip in `move_npmrc` | npm never reads those files | removed (B-062) |

Checked with no finding: no Docker socket path can be mounted (refused before the argv is built); the only mount is the throwaway copy; tests run with `--network none`; the lockfile is never regenerated in s6; secrets never reach a container (the copy has no `.env` beyond the repo's own files and `.npmrc` files are moved out first).

### End-to-end result

`results/19-sandbox/summary.md`: goof run `20261207T063224Z-c322`, s6 `not_run` "waiting for Gate A2: no set approved yet; Docker not installed"; on a copy with scripted Docker, every command recorded (20, all hardened), verdict FAILED from the real rescan, retries PARTIAL.

### git

`git status --porcelain` before the commit: `README.md`, `docs/` (BUGS, CHANGELOG, CODEMAP, DESIGN, PHASES, verification/phase-5), `guardian/cli.py`, `guardian/core/base.py`, `guardian/core/models.py`, `guardian/core/report.py`, `guardian/core/sandbox.py`, `guardian/packages/npm/__init__.py`, `guardian/packages/npm/sandbox.py`, `guardian/steps/gate_a.py`, `guardian/steps/s6_sandbox.py`, `results/19-sandbox/summary.md`, tests (`core/test_sandbox_cmd.py`, `steps/test_s6_sandbox.py`, `steps/test_set_hash.py`, `steps/test_lockfile_mismatch.py`, `steps/test_relock_isolation.py`, `steps/test_db_snapshot.py`, `steps/test_gates.py`, `steps/test_s3_risks.py`, `steps/test_s4_prioritise.py`). No path outside the workspace changed.

## Phase 5 done when (2026-12-07)

DESIGN.md section 12: "an approved set ends VERIFIED or PARTIAL honestly; a mismatched lockfile ends FAILED; `contract/test_only_http_approves` passes". Phase prompt (owner, Docker later): "plans and both gates work through HTTP with hashes; contract/test_only_http_approves passes; s6 verdict rules (VERIFIED, PARTIAL, FAILED) unit-tested; live s6 recorded not_run until Docker".

Command: `uv run pytest tests/contract/test_only_http_approves.py tests/steps/test_gates.py tests/steps/test_conflict.py tests/steps/test_manual_plans.py tests/steps/test_s5_plans.py "tests/steps/test_s6_sandbox.py::test_verdict_rules" tests/steps/test_set_hash.py tests/steps/test_lockfile_mismatch.py tests/steps/test_relock_isolation.py tests/core/test_sandbox_cmd.py` gave `72 passed`.

| Check | Expected | Actual | Result |
|---|---|---|---|
| Plans | one plan per package with `plan_hash`; npm-app equals the OSV known answers | `test_s5_plans.py` PASS; goof 102 plans (result 17), five targets equal an independent OSV recomputation | PASS |
| A1 through HTTP by `plan_hash` | named decisions recorded with audit events; changed hash, manual approve and conflicts refused | `test_gates.py`, `test_conflict.py`, `test_manual_plans.py` PASS; goof copy over real HTTP (result 18) | PASS |
| A2 through HTTP by `set_hash` | set with combined diff and one relock; changed set, unprepared lockfile, withdrawn A1 refused | `test_gates.py` PASS; goof copy: set A0001 `lockfile_not_prepared` without Docker, approve refused, reject recorded (result 18); with scripted Docker the set is `prepared` and A2 approves it (result 19) | PASS |
| Only HTTP approves | approvals written only by `routes_approval.py` | `contract/test_only_http_approves.py` PASS (AST scan with planted writers) | PASS |
| s6 verdict rules | FAILED if any fail; PARTIAL if any not_run or warn; VERIFIED only if all pass | `test_verdict_rules` (6 cases) PASS; scripted VERIFIED, PARTIAL and FAILED runs in `test_s6_sandbox.py` | PASS |
| Mismatched lockfile ends FAILED | `npm ci` refusing an out-of-sync lockfile gives install fail and FAILED | `test_lockfile_mismatch.py` PASS with npm's message through the real `docker_cmd`; the live `npm ci` behaviour waits for Docker | PASS (unit), live not_run |
| An approved set ends VERIFIED or PARTIAL honestly | live install, tests and rescan in Docker | Docker not installed: goof s6 `not_run` "waiting for Gate A2: no set approved yet; Docker not installed" (result 19); a scripted-Docker run ends FAILED from the real rescan, never a made-up VERIFIED | not_run (owner decision 2026-12-07) |
| Live s6 recorded not_run until Docker | `not_run` with the reason, shown in the report | `steps/s6.json` and the report's s6 line on goof | PASS |

## ponytail-audit (end of phase 5, 2026-12-07)

Scope: the whole repo, deepest on the phase 5 flows (plans, gates, sets, s6, the API) and the paths they share (run folder, audit chain, scanners, plugins). Load assumed: one person on one machine, one `guardian ui` process.

| Group | Finding | Case | Outcome |
|---|---|---|---|
| Must fix | A second s6 run on one set crashed | install did not run (Docker exit 125), so no log, so attempt `-1` reused and the write-once rescan files existed | B-064 fixed, regression test, 2 of 2 mutations caught |
| Should fix | none open | the review findings of each module (B-057, B-058, B-061, retries never VERIFIED, docker 125, `move_npmrc` skip) were fixed before their commits | |
| Known limits (decisions, not findings) | a set build holds the API lock for the relock (up to `[sandbox] timeout_s` per project); two `guardian ui` processes on one runs folder are not coordinated; `toml_set` not built | one local user; `docs/PHASES.md` Deferred | recorded |

Not read in depth this pass: the scanner parsers (`steps/s3_risks.py`) and the agent harness, unchanged since their own audits (phase 2b, phase 4).

## ponytail-debt

`shortcut:` comments: one (`core/intel.py`, intel day folders never pruned), listed in `docs/PHASES.md` Deferred. New Deferred rows this phase: `toml_set`; live s6 and relock; `npm ci` mismatch and hostile `.npmrc` now unit-tested, live check waits for Docker.

## Phase 5 status

Done on 2026-12-07 with live s6 `not_run` until Docker (owner decision). Owner to-do: install Docker Desktop (WSL 2), `uv run guardian doctor`, then one live `guardian step s6` on an approved goof set.
