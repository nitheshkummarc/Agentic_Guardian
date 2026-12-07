# Result 18: approval API (Gates A1 and A2)

- **Module:** approval API (phase 5): `guardian/api/app.py`, `guardian/api/routes_approval.py`, `guardian/steps/gate_a.py`, `guardian ui`
- **Date:** 2026-12-07
- **Target:** the goof run of result 17, `20261206T192402Z-8270` (`https://github.com/snyk-labs/nodejs-goof` at `add14ba59e98240d9e00a235dd7d42cd61ae9912`, passed to `guardian run` as input)
- **Server:** `uv run guardian ui --port 8765` (127.0.0.1); fastapi 0.165.2, uvicorn 0.55.0
- **Docker:** not installed, so no set lockfile can be prepared (Task 4: "Without Docker, A2 shows lockfile not prepared and the set cannot be approved")

## On the real run (read and refusals only; nothing written)

| Call | Answer |
|---|---|
| `GET /runs/20261206T192402Z-8270/gates` | 200: 102 plans with `plan_hash`, 0 conflicts, 0 decisions, 0 sets (`raw/gates-real.json`) |
| `POST .../plans/P0047/decision` with a stale `plan_hash` | 409 `plan changed: plan_hash differs` |
| `GET .../gates` with `Host: evil.example` | 400 `Invalid host header` |
| `POST .../sets` with nothing approved | 409 `no plan is approved at A1` |
| `runs/20261206T192402Z-8270/approvals.json` afterwards | does not exist |

## Full flow on a copy of the run

No agent approves a real run (safety.md). The approve path ran on a copy in `.cache/e2e-gates/runs/`, served by the same app on port 8766, with the approver name `e2e-check (Claude, verification copy)`. Every call and answer is in `raw/http-calls.json`.

| Step | Answer |
|---|---|
| A1 approve P0047 lodash, P0018 debug, P0054 minimist, P0057 mongodb (each by its `plan_hash`) | 200 each |
| A1 approve P0059 morgan (manual: spec `latest`) | 409 `manual plans can only be acknowledged` |
| A1 acknowledge P0059 | 200 |
| `POST /sets` | 200: set `A0001`, status `lockfile_not_prepared` (npm has no relock until the sandbox module), files `package.json` only, `set_hash` `4887d40e66c0...` |
| A2 approve A0001 by its `set_hash` | 409 `set cannot be approved: lockfile not prepared` |
| A2 with a wrong `set_hash` | 409 |
| A2 reject A0001 | 200 |
| `audit.verify(audit.jsonl)` | intact; 6 approval events (A1 x4 approve, A1 acknowledge, A2 reject) |

The combined diff (`raw/set-A0001.diff`) changes only `package.json`: `lodash` 4.17.4 to 4.18.0 (direct, the installed copy is vulnerable), and an `overrides` block `debug: 4.3.1`, `lodash: $lodash`, `minimist: 1.2.6`, `mongodb: $mongodb` (mongodb's direct `^3.5.9` untouched, B-054). The analysed copy `src/` is unchanged.

## Change against the previous result (17, remediation)

No change to s1 to s8 or the plans: the gates read `steps/plans.json` and write only `approvals.json`, `audit.jsonl` events and `raw/sets/`.
