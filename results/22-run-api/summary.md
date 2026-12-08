# Result 22: run API

- **Module:** run API (phase 7): `guardian/api/routes_runs.py` (start, list and read runs, step files, events as server-sent events, evidence, paths, raw files, reports, settings, preflight), `guardian/steps/sequence.py` (one step order for `guardian run` and the API, `describe` for counts and summaries), `events.jsonl` with agent calls mirrored by `agents/recorder.py`, the `/api` prefix, the shared `Name` field in `api/routes_approval.py`, the built frontend served by `guardian ui` (D76, D77)
- **Date:** 2026-12-08
- **Tools:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `2026-12-08` (downloaded by this run: the newest stored snapshot was older than `db_max_age_days`)
- **Docker:** not installed; s6 is `not_run`
- **Agents:** caps all 0 in a run config (`[agents] triage_top_n = 0`, `inspect_max = 0`, `review_max = 0`, `challenge_max = 0`): today's Groq quota is kept for the phase 6 hold-out evals

## goof through the API

```
uv run guardian ui --port 8766 --config <no-agents config>
GET  /api/preflight?target=https://github.com/snyk-labs/nodejs-goof
POST /api/runs {"target": "https://github.com/snyk-labs/nodejs-goof", "ref": "add14ba59e98240d9e00a235dd7d42cd61ae9912", "consent_by": "Owner"}
  -> 202 {"id": "20261208T073430Z-0f65"}
```

Preflight before the run (nothing fetched): fetch a clone from `github.com`, vulnerability databases ("download: no snapshot within db_max_age_days"), KEV from `www.cisa.gov`, EPSS from `api.first.org`; send public package names and versions to `registry.npmjs.org, pypi.org`, and (before B-081) findings to `api.groq.com` although every agent cap was 0. After B-081 the agent sends are listed only when a cap is above 0.

`GET /api/runs/20261208T073430Z-0f65` after the run (state `finished`), each line from a `step_finished` event:

```
s1 ok 9.77 s: 2 manifests routed, commit add14ba59e98240d9e00a235dd7d42cd61ae9912
s2 ok 3.08 s: 987 components, 1649 edges, 0 gaps
s3 ok 540.34 s: 324 vulnerabilities, 231 advisories, 0 secrets, 8 signals, database snapshot 2026-12-08
s4 ok 4.66 s: 332 scored (0 critical, 37 high, 282 medium, 13 low, 0 info), 1 in KEV
plans ok 10.78 s: 96 actionable, 6 manual (0 secrets), 39 major
s5 ok 0.08 s: 0 AI opinions, 0 inspections, 0 plan reviews, 0 agent calls
s6 not_run 0.03 s: waiting for Gate A2: no set approved yet; Docker not installed
s8 ok 0.14 s: report.json, report.html
run finished in 9 min 29 s
```

s3 took 9 minutes: it downloaded the `2026-12-08` databases and shared the machine with a full test run.

The event stream (`curl -N /api/runs/<id>/events`) delivered `run_queued`, then `step_started` and `step_finished` for each step in order while the run went on, and closed after `run_finished`.

## Against the CLI run of result 21

Compared with run `20261207T121143Z-1232` (`guardian run`, same commit, snapshot `2026-12-06`):

| Step | Compared | Result |
|---|---|---|
| all eight | status and `counts` in each step file | equal |
| s3 | the 324 findings as (purl, advisory) | equal |
| s4 | the 332 priorities as (finding, score, band) | equal |
| plans | the 102 `plan_hash` values in order | equal |

The two-day newer database snapshot changed no finding on goof.

## Older runs

`GET /api/runs` lists the 29 stored runs. Runs made before `events.jsonl` now show each step's counts and summary from their step files through `sequence.describe` (B-079), the same text the events of a new run carry: run `20261207T121143Z-1232` reads `987 components, 1649 edges, 0 gaps` and so on, where it read only "ok" before.

## Checks

- `tests/api/test_routes_runs.py` 14 tests, `tests/steps/test_sequence.py` 4, `tests/contract` with R8's new readers, full suite: see `docs/verification/phase-7.md`.
- Break-to-prove: 17 of 17 mutations caught after B-086 (`raw/mutations.json`).
