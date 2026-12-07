# Phases: status, one prompt per phase, deferred items

How the build is run: one phase per working session. Each phase starts from the prompt below in a new session, works module by module on `main` (`.claude/rules/workflow.md`), and ends with its "done when" checks (DESIGN.md section 12) and a status update here.

## Status (2026-12-07)

| Phase | Build | Status | Record |
|---|---|---|---|
| 0 | tools.lock and setup, `guardian doctor`, fixtures, tool probe, config sweep | done | `docs/verification/phase-0.md`, results 01 to 04 |
| 1 | core, s1 intake, s2 inventory, contract tests | done | `docs/verification/phase-1.md`, results 05 to 08 |
| 2a | s3 vulnerabilities on the DB snapshot, s4 `vuln` kind, intel, s8 report | done (2026-11-27) | `docs/verification/phase-2a.md`, results 09, 10, 11 |
| 2b | Gitleaks wrapper, `rules/`, `secret` and `signal` kinds | done (2026-12-06) | `docs/verification/phase-2b.md`, results 12, 13 |
| 3 | npm plugin | done (2026-12-06) | `docs/verification/phase-3.md`, result 14 |
| 4 | agent harness, Triage Analyst, Challenger | done (2026-12-06); hold-out eval run once (quota-limited); re-run on the D69 models | `docs/verification/phase-4.md`, results 15, 16 |
| 5 | plan_fix, minimal approval API (A1, A2), s6 for npm | done (2026-12-07); live s6 not_run until Docker | `docs/verification/phase-5.md`, results 17, 18, 19 |
| 6 | Python plugin, Package Inspector, Upgrade Reviewer | in progress: python plugin committed; more agents built; hold-out evals of the full roster pending (quota-limited) | `docs/verification/phase-6.md`, results 20, 21 |
| 7 | run API, product frontend (`frontend/`), Gate B, s7 | planned (owner asked 2026-12-07) | |

Results folders continue in build order: 09 onwards (`results/<NN>-<module>/`).

## Common start (every phase prompt begins with this)

```
Continue building Supply Guardian in this workspace only (supply-guardian/).
Read CLAUDE.md first (live status, next step, session tools), then .claude/rules/, then only the
DESIGN.md sections this phase needs (map in .claude/rules/project.md).
Work on main (no phase branches unless the owner asks). Use only this
repo's .venv through uv (full path to uv.exe in the Bash tool; unset VIRTUAL_ENV if it points
elsewhere).
For each module of the phase, in the CLAUDE.md modules table order, follow workflow.md fully:
probe the real tool, tests first from DESIGN.md, smallest complete change, verify (tests,
break-to-prove with .claude/tools/mutate_run.py, ruff, mypy, stage checks), the full module check
(step 7b, .claude/tools/module_check.py: every output against known answers, dead and duplicate
code, leakage, root cause of every finding), docs in the same step (CODEMAP, BUGS, verification
record, README, CLAUDE.md), ponytail-review, then run the module end to end on
https://github.com/snyk-labs/nodejs-goof at add14ba59e98240d9e00a235dd7d42cd61ae9912 passed as
CLI input, write results/<NN>-<module>/summary.md, and make one whole-module commit (one-line
message, no design version, no AI attribution, no push). Report one status line per module.
Stop and ask only when: a check keeps failing after three focused attempts; a decision is not
covered by DESIGN.md; something would deviate from DESIGN.md; an owner action is needed.
At the end of the phase: run its "done when" checks into docs/verification/phase-<n>.md, update
docs/PHASES.md status, update CLAUDE.md
for the next session, then stop.
```

## Phase prompts

### Phase 2a: vulnerabilities, scoring, report

```
<common start>
Phase 2a. Modules: vulnerability scan, prioritise vuln, report.
- vulnerability scan: core/dbcache.py (dated snapshot .cache/db/<date>/, snapshot id and sha256
  recorded in raw/db_versions.json, retention while a run references it); OSV-Scanner
  (--offline-vulnerabilities, --no-ignore, --config ours) and Grype (-c ours, auto-update off)
  in core/scanners.py, raw output kept write-once; steps/s3_risks.py merging advisories by alias
  (D5, union; a one-sided finding stays visible); fix B-009 (an OSV version taken from a range
  lower bound is labelled "version assumed by the scanner", never a confirmed installed
  version); contract/test_config_sweep live on hostile-config; steps/test_db_snapshot.
- prioritise vuln: core/intel.py (CISA KEV, EPSS through core/http.py, dated cache .cache/intel),
  s4 vuln kind with the section 10 weights, priors and overrides; band calibration cases for vuln.
- report: core/report.py and steps/s8_report.py (report.json and report.html; every number equals
  steps/*.json; frontend.md rules for the HTML).
Known answers: tests/expected/*.toml vulns; goof baseline 229 advisories in both scanners
(results/04). Done when: vulnerabilities and scores for every fixture; report renders.
```

### Phase 2b: leaks and signals

```
<common start>
Phase 2b. Modules: leaks, signals.
- leaks: Gitleaks wrapper in core/scanners.py (masking test first): git mode on a no-checkout
  scan clone, --config ours, --ignore-gitleaks-allow, -i <empty dir>, report from stdout
  (-r - -f json), field allow-list (DESIGN.md Task 2b), vendor prefix only, no hashes;
  core/redact.py; rules/files.py (.env, key files, Dockerfile ARG/ENV, workflow secrets);
  rules/secret_severity.toml; secret kind in s4; contract/test_secret_never_stored (planted fakes
  in files, commit messages and history never appear under runs/<id>/; note SAFETY.md: Gitleaks
  does not scan commit messages).
- signals: rules/docker.py, rules/ci.py, rules/rules.toml, signal kind in s4, band calibration
  (steps/test_band_calibration). Known answers: tests/expected/mixed-app.toml signals.
Run ponytail-audit at the end of 2b (skills.md).
Done when: planted secrets found, reduced to allow-listed fields, absent from the run folder;
band calibration passes.
```

### Phase 3: npm plugin

```
<common start>
Phase 3. Module: npm plugin (guardian/packages/npm/: detect, inventory, signals,
build_file_signals, leaks, archive_ref, reachability, rules.toml, knowledge.md, data/popular.txt)
plus core/fetch.py for archive_ref (registry URL and hashes, never the lockfile resolved URL;
core/test_fetch). Extend fixtures for typosquat, install scripts and integrity mismatch (synthetic,
.invalid hosts). test_every_package and test_combinations now run with npm.
Known answers: direct and dev from package.json vs lockfile root (two paths), the dev root edge
Syft misses (SAFETY.md), lock lines in tests/expected/npm-app.toml.
Done when: direct/dev, lock lines, typosquat, install scripts and integrity mismatch on the npm
fixture.
```

### Phase 4: agents

```
<common start>
Phase 4. Modules: agent harness (agents/ harness, guards, claims, recorder, schemas, specs,
orchestrator, tools, knowledge, prompts; core/llm.py with Groq, Gemini, DeepSeek adapters), then
triage agents (Triage Analyst, Challenger, at least 10 labelled cases each plus a hold-out set).
Tests use a scripted fake model only (agents.md). Default provider Groq (now D69: gpt-oss-120b, Challenger qwen3.8-27b).
Owner decision 2026-11-27: live evals skipped for now (CLAUDE.md Deviations); record them
not_run. Before any live call: owner adds keys to .env, Groq Zero Data Retention on, Gemini only
with a billed project (SAFETY.md, Model providers).
Done when: a passing test for each rule R1 to R14; budget test passes; eval counts recorded on the
hold-out set (not_run until keys, per the owner's decision).
```

### Phase 5: remediation and validation (Docker later)

```
<common start>
Phase 5. Modules: remediation (plan_fix, core/edits.py), approval API (api/app.py,
api/routes_approval.py with A1 and A2 only; contract/test_only_http_approves), sandbox
(core/sandbox.py hardened docker run, s6 for npm).
Owner decision 2026-12-07: Docker is installed later. Build plan_fix (one plan per package,
npm overrides and package.json edits through core/edits.py, manual plans for secrets and anything
v1 cannot edit), the approval API (FastAPI; add fastapi and uvicorn with uv add, pinned, a DESIGN.md
section 13 row; A1 by plan_hash, A2 by set_hash, names required, audit events; only
routes_approval.py records approvals) and core/sandbox.py with unit tests of the exact docker
command (every hardening flag, no socket mount, image digests from tools.lock), set lockfile built
in the sandbox when Docker exists. Mark every live s6 check not_run with "Docker not installed",
record it under Owner to-do, and do not stop: finish the phase without Docker.
Agents (D69): Groq gpt-oss-120b, Challenger qwen3.8-27b, Gemini free fallback (D70). The Upgrade
Reviewer is phase 6.
Run ponytail-audit at the end of 5.
Done when: plans and both gates work through HTTP with hashes; contract/test_only_http_approves
passes; s6 verdict rules (VERIFIED, PARTIAL, FAILED) unit-tested; live s6 recorded not_run until
Docker.
```

### Phase 6: Python plugin and more agents

```
<common start>
Phase 6. Modules: python plugin (guardian/packages/python/, pinned requirements in v1; PEP 621
pyproject.toml and Pipfile inventory with manual plans and the v1 reason, filling the Syft gap in
SAFETY.md; steps/test_python_scope; vendor_dirs for installed copies), then more agents (Package
Inspector with npm read_package_file over a fetched archive, Upgrade Reviewer on each plan), each
with an AgentSpec, a prompt, R1 to R14 coverage and at least 10 labelled cases plus a hold-out
set in tests/agents/eval/cases.toml.
Models (D69, D70): every agent on Groq gpt-oss-120b except the Challenger (qwen3.8-27b); one
model's free daily quota (200,000 tokens) covers about 27 agent calls, so run the hold-out eval
per agent on separate days or with --split holdout only, and log every run as in
docs/verification/phase-4-eval-runs.md (expected, answer, grounded or not, cause of each miss).
Done when: contract tests pass with both plugins; fake-ecosystem test passes; full roster
evaluated on the hold-out set (counts with model and date).
```

### Phase 7: product frontend and run API (owner asked, 2026-12-07)

```
<common start>
Phase 7. Modules: run API (guardian/api/routes_runs.py), frontend (top-level folder frontend/),
then Gate B and s7 (draft PR, off by default, never merges).
Owner decisions 2026-12-07: the UI is a real product in its own folder frontend/ (this replaces
guardian/ui/ in DESIGN.md section 5 and the "no build step" line in .claude/rules/frontend.md:
update both first, with a DESIGN.md section 13 row). Stack: Vite + React + TypeScript, react-router;
no UI kit, no CSS framework, no icon font: our own design tokens (colour, type scale, spacing,
radius, elevation) in plain CSS modules; dependencies minimal, exact versions, package-lock.json
committed, installed with npm ci; dev server proxies to the FastAPI app; the production build is
served by FastAPI as static files.
- Run API (read-only except starting a run and the existing approval routes): POST /runs (target,
  ref, consent name), GET /runs, GET /runs/{id}, GET /runs/{id}/steps/{step} (the stored
  steps/sN.json as is), GET /runs/{id}/events (server-sent events: step started, step finished
  with status and counts, agent call finished), GET /runs/{id}/evidence/{eid}, report files.
  Runs execute in a background worker; the API never changes a score or a verdict. Tests with
  FastAPI's TestClient on fixture runs.
- Pages (each with one primary action): Home (recent runs, start a run), New run (target, ref,
  consent, what will be fetched and sent before anything is), Run overview (live step timeline
  s1 to s8 with status, duration and the key counts of each step as it finishes, so the user sees
  intermediate results without waiting for the report), one page per step showing its result:
  intake (snapshot, manifests routed, unsupported files), inventory (components, direct and dev,
  dependency graph with a text alternative, coverage gaps), risks (vulnerabilities, secrets as
  prefix only, signals, scanner and database snapshot), prioritise (score, band, every factor with
  its grade and basis, confidence), investigate (AI opinions labelled "AI opinion", claims with
  evidence links, dropped and masked counts, disputes with both views, which model answered,
  fallback flagged), plans and gates A1, A2, B (hashes, names, disabled until the precondition
  holds), sandbox (VERIFIED, PARTIAL, FAILED from the stored verdict, or not_run with the reason),
  report (open and download). Finding detail with dependency path, evidence and raw-output links.
  Settings (providers, which keys are present, never the values; quotas used today).
- Design quality (owner): it must look and feel like a crafted product, not a generated template.
  Use the impeccable skill for a PRODUCT.md and a frontend/DESIGN.md first (keep them in
  frontend/, never docs/DESIGN.md), and emil-design-eng for motion (step progress, state changes,
  button feedback; respect prefers-reduced-motion). Clear information hierarchy, dense but calm
  tables, real empty, loading, partial and error states for every view, keyboard navigation,
  visible focus, 44px targets, works at 360px, light and dark. Owner's standing rules from
  frontend.md: no purple, violet or indigo; no pill-shaped text buttons; no AI-sounding copy or
  "made with AI" tags; no em dashes; severity as text plus colour; every number from a stored run.
- Verify in a real browser (run skill or Playwright through uv if the owner approves the
  dependency): every page on goof run results and on a run in progress, at 360px and desktop,
  light and dark, keyboard only; screenshots into results/<NN>-frontend/.
Done when: a user can start a run from the browser, watch each step's results appear, read every
finding with its evidence and AI opinion, and pass A1 and A2 through the UI; API tests and
frontend type checks and tests pass; screenshots recorded.
```

## Deferred

Items a later phase or the owner must close. Every `shortcut:` comment in code is listed here.

| Item | Where | Closed by |
|---|---|---|
| `npm ci` lockfile mismatch on the pinned sandbox image | `docs/SAFETY.md` section 17; s6 maps it to install `fail` (`steps/test_lockfile_mismatch.py`, scripted npm message) | owner installs Docker, then one live s6 run |
| Live s6 and relock (install, build, tests, set lockfile) | `not_run` "Docker not installed" on goof (`results/19-sandbox/`) | owner installs Docker, then `guardian step s6` on an approved set |
| Hostile `.npmrc` ignored once moved aside | `docs/SAFETY.md` section 17; moving aside unit-tested (`steps/test_relock_isolation.py`) | owner installs Docker, then one live relock |
| Live agent evals | CLAUDE.md Deviations (owner decision) | owner adds API keys, then `uv run python -m tests.agents.eval.runner --runs 3` |
| `guardian doctor` with a non-default Docker context (clean HOME hides `~/.docker`) | `docs/verification/phase-0.md`, doctor review | phase 5 with Docker |
| Entry-level coverage gaps (unpinned and unread manifest entries) | `docs/SAFETY.md` (Syft facts) | plugins, phases 3 and 6 |
| `shortcut:` intel day folders in `.cache/intel/` are never pruned (about 2 MB a day) | `guardian/core/intel.py` `kev()` | when runs are scheduled |
| Reachability R2 and R3 (advisory function used, called in a handler) | D61; `[score.kinds.vuln.reachability]` r2, r3 unused | an advisory source naming affected functions |
| npm change rules (suspicious update, install script added) need a base ref | `packages/npm/signals.py`; Task 2 "Change rules" | decided 2026-12-06 (v3.10): built with PR mode (phase 7), the only runs that pass `--base-ref` |
| Package Inspector and Upgrade Reviewer on real registry archives (layout, changelog names) | `results/21-more-agents/` (agents off; evals use synthetic archives) | one live goof run with agents after the hold-out evals |
| Live agent calls and per-provider JSON behaviour | `docs/SAFETY.md` (structured JSON row); harness asks for plain JSON and validates it | owner adds API keys |
| `toml_set` edit kind (DESIGN.md section 5) | `core/edits.py`; no v1 plan edits TOML (pyproject is manual) | the first plan that edits TOML |
| Registry metadata calls are sequential (about 950 on goof's first run; cached after) | `core/fetch.py` `registry_json()` | when first-run time matters |
