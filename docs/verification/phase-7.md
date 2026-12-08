# Phase 7 verification record

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (`tools/tools.lock`). Windows 11, Python 3.11.6, Node 24.19. Tests scan with the database snapshot `2026-11-27` (pinned in `tests/conftest.py`); the API goof run downloaded `2026-12-08`. Docker is not installed: every live sandbox check stays `not_run`. Agents were off for the goof runs (all caps 0) to keep the Groq quota for the phase 6 hold-out evals.

## Module: run API (2026-12-08)

Contents: `guardian/api/routes_runs.py`, `guardian/steps/sequence.py`, `events.jsonl` in `core/workspace.py` (`EVENTS`, `append_event`, `read_events`), agent calls mirrored in `agents/recorder.py` `audit_event()`, `s1_intake.intake(run=...)`, `cli.cmd_run` on `sequence.run_all`, the `/api` prefix and the built frontend in `api/app.py`, the shared `Name` field in `api/routes_approval.py`. Design v3.18 (D76).

### Tests (written first)

The first run failed for the right reasons: `ModuleNotFoundError: No module named 'guardian.steps.sequence'`, `intake() got an unexpected keyword argument 'run'`, and 404 for every `/api/runs` route.

| Test | Promise |
|---|---|
| `api/test_routes_runs.py::test_start_run_returns_id_and_runs_in_background` | POST /runs answers 202 with an id at once; the worker runs the steps; GET shows it finished |
| `::test_start_run_refuses_bad_input_before_any_folder` | a refused target, a blank name or an unknown field is refused before any run folder exists |
| `::test_step_file_returned_as_stored` | a step file is returned byte for byte; other names, other files in `steps/` and unknown runs are 404 |
| `::test_events_stream_steps_and_agent_calls_then_ends` | the stream gives `run_queued`, `step_started`, `agent_call`, `step_finished`, `run_finished` in that order and closes (B-077) |
| `::test_run_without_events_file_reads_as_finished_from_run_json` | an older run reads from run.json, with counts and summaries from its step files; an unreadable file is skipped (B-079) |
| `::test_step_rerun_after_the_run_reads_from_run_json` | a step rerun after the run (s6) shows its stored result (B-084) |
| `::test_interrupted_run_is_named` | events with no end and no live worker read as interrupted |
| `::test_evidence_raw_and_report_files` | evidence by id, raw files inside `raw/` only (a real file above it stays unreachable), reports |
| `::test_settings_show_key_presence_never_values` | a key's presence, never its value |
| `::test_api_never_scores_or_approves` | the only write routes are POST /runs and the approval routes |
| `::test_tokens_today_sums_only_todays_runs_and_real_calls` | today's UTC runs only; not_run calls not counted |
| `::test_preflight_lists_fetches_and_sends_without_fetching` | hosts named from config, model sends only with a key and a call cap (B-081), nothing fetched, no folder made |
| `::test_paths_from_the_report_function` | paths from `core/report.py` `paths`; 404 before s2 |
| `::test_frontend_served_with_router_fallback_and_api_kept` | built files served, client routes get index.html, nothing outside `dist/`, unknown `/api` paths stay 404 |
| `steps/test_sequence.py` (4 tests) | step order and events equal run.json; a raising step skips to s8, which still runs; a bad target makes no folder; no events file reads as empty |
| `contract/test_scores_unchanged_by_agents` | R8 readers now include `routes_runs.py` and `sequence.py`, display only (D76) |

### Break-to-prove

17 of 17 mutations caught (`results/22-run-api/raw/mutations.json`) after B-086 tightened two tests and removed a check with no effect: target check before the folder, interrupted state, stream end, raw jail, key presence, step names, both `tokens_today` filters, the older-run fill and its unreadable-file skip, the run.json precedence, the agent-call mirror, the skip-to-s8 rule, and the three frontend-serving checks (API paths kept, jail, router fallback).

### Static checks and suite

| Check | Result |
|---|---|
| `ruff check guardian tests`, `ruff format --check` | clean |
| `mypy guardian` | no issues in 77 source files |
| Full suite | `uv run pytest`: 1,102 tests collected, exit code 0 (2026-12-08, after the last code change) |

### Module check (workflow 7b)

| Part | Result |
|---|---|
| Dead code | candidates only FastAPI route handlers (decorator dispatch), the pytest fixture and HTMLParser hooks, as before |
| Duplicates | one found: the blank-name validator in `routes_runs.RunRequest` and `routes_approval.Body`; now one `Name` type |
| Docstrings | one missing (`tests/api/__init__.py`), added |
| Dynamic dispatch | none |
| Gitleaks | files 0, history 1 (B-038 placeholder, known) |
| Text leak scan | 0 hits in 399 files |

### End to end (goof through the API)

`results/22-run-api/summary.md`: `POST /api/runs` on goof at `add14ba5`, the stream followed with `curl -N`, finished in 9 min 29 s; every step file's status and counts, the 324 findings, 332 scores and bands, and 102 `plan_hash` values equal the `guardian run` result of `20261207T121143Z-1232`.

### Review

ponytail-review of the diff: B-083 (frontend), B-084 (rerun status), B-085 (frontend); the duplicate validator merged. Bugs found while building: B-077, B-078, B-081, B-086. All fixed.

## Module: frontend (2026-12-08)

Contents: `frontend/` (Vite, React, TypeScript, react-router; `package-lock.json`), `PRODUCT.md`, `DESIGN.md`; README "Web app"; `.claude/rules/frontend.md` (local). Design v3.18 (D77). Dependencies: react 19.3.1, react-dom 19.3.1, react-router 8.5.3; dev: vite 8.4.1, @vitejs/plugin-react 6.3.1, typescript 7.0.2, @types/react 19.3.3, @types/react-dom 19.3.0, vitest 5.1.2. Installed with `npm ci` from the lockfile; no UI kit, CSS framework or icon font.

### Checks

| Check | Result |
|---|---|
| `npm run typecheck` | no errors (strict, `noUncheckedIndexedAccess`) |
| `npm test` | 12 passed: run line states, gate view, next action order, event folding, formatting |
| `npm run build` | 126 modules; served by `guardian ui` at `http://127.0.0.1:8765/` |
| Browser (Edge headless) | 21 screenshots in `results/23-frontend/screens/`: every page on the goof runs, desktop and 360 CSS pixels, light and dark |
| Numbers on screen | checked against the step files (`results/23-frontend/summary.md`) |
| Owner rules | no purple, violet or indigo in `tokens.css`; no pill buttons (radius 6px); no em dash in `frontend/` (search: 0); severity always with its word |

Bugs found in the browser and in review: B-079, B-080, B-082, B-083, B-085, all fixed.

### Second pass: browser checks with Playwright (2026-12-08, owner request)

Owner: "add playwright and do the click-through", and check the app against good real sites. Playwright 1.65.3 added with `uv add --dev` (pinned, `uv.lock`; `requirements.txt` unchanged, it exports runtime packages only), driving the installed Edge (D78, design v3.19). Details and every number in `results/23-frontend/summary.md`.

| Check | Result |
|---|---|
| A1 click-through (copy of `20261208T073430Z-0f65`) | Approve disabled without a name; approve, defer, reject, acknowledge clicked; 5 decisions stored with the name and a `hash` equal to each plan's `plan_hash` |
| A2 click-through | set A0001 built from the two approved plans; Approve at Gate A2 disabled with the Docker reason; status `lockfile_not_prepared` (refused by design without Docker) |
| Keyboard only | name field and Approve reached by Tab, Enter stored the decision, focus moved to the next plan (B-089) |
| Start a run from the browser | New run form, Start disabled until consent; run `20261208T082011Z-329e` finished; s2, s3, s4 and plans equal to `...-0f65` one by one; steps shown as they finished (`27-run-live.png`) |
| `uv run python scripts/ui_check.py --run 20261208T082011Z-329e` | 11 pages, 360 and 1440px, light and dark, 40 Tab stops: 0 problems |
| Break-to-prove (checker and fixes) | B-088 sizes put back: 92 problems; B-087 rule put back: "no focus ring on 'Review plans'"; B-089 focus call removed: focus on `body` after the decision; B-090 old note: 3 tests fail on the expected text |
| `npm run typecheck`, `npm test`, `npm run build` | no errors; 12 passed; 126 modules, CSS 29.2 kB, JS 349.7 kB (106.5 kB gzip) |
| `uv run ruff check`, `ruff format --check`, `mypy` | pass (81 source files) |
| `uv run pytest` (full suite) | 1,102 passed, exit 0 |
| Module check (workflow 7b) | dead-code candidates are FastAPI routes and pytest hooks only; duplicates 0; Gitleaks files 0, history 1 (B-038 placeholder); text leak scan 0 hits in 413 files; screenshots read by eye: run ids, the goof URL and the name "Test reviewer" only |
| Screenshots | 01 to 21 retaken on the new layout, 22 to 28 new |

Bugs: B-087 to B-091, all fixed.

### Done when (phase 7, this far)

| Item | State |
|---|---|
| Start a run from the browser | PASS: run `20261208T082011Z-329e` started from the New run form with Playwright, equal to the API run |
| Watch each step's results appear | PASS: `27-run-live.png` taken mid-run (s1, s2 done, s3 running), `28-run-finished.png` after |
| Read every finding with its evidence and AI opinion | finding page with path, factors, evidence and AI opinion panel; goof has no AI opinion (agents off), so the panel shows "No agent looked at this finding in this run" |
| Pass A1 and A2 through the UI | A1 PASS by click and by keyboard; A2: the set is built and shown with its diff and `set_hash`, approval refused by design until Docker prepares the lockfile (owner to-do) |
| API tests, type checks, frontend tests | pass |
| Screenshots | recorded |

Open: Gate B and s7 module; A2 approval once Docker is installed.
