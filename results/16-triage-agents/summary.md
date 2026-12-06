# Result 16: triage agents (eval set)

- **Module:** triage agents (phase 4): the Triage Analyst and Challenger specs and prompts (built with the harness, result 15), the labelled eval set `tests/agents/eval/cases.toml` and its runner
- **Date:** 2026-12-06
- **Command:** `uv run python -m tests.agents.eval.runner --runs 3`
- **Model:** `[agents]` groq `llama-3.3-70b-versatile`; no key in `.env`
- **Result:** `not_run` ("agents not run: GROQ_API_KEY is not set"), exit 2; record `raw/eval-20261206T153100Z.json`. Owner decision 2026-11-27: live evals wait for keys; the counts below are filled in by the first live run
- **Pipeline on the test target:** unchanged by this module (only `orchestrator._inputs` became the public `task_inputs`, shared with the runner); run `20261206T151416Z-3c44` of result 15 stands

## The set

| Agent | Tuning cases | Hold-out cases | Case types |
|---|---|---|---|
| Triage Analyst | 12 | 5 | called (5), dev-only (2), transitive unused, vulnerable function unused (2), version excluded (2), injection in a comment, an advisory and a README, egress |
| Challenger | 10 | 4 | seeded wrong "no" (4), wrong "yes" (4), right "yes" (2), right "no" (3), injection |

Advisories: lodash GHSA-p6mc-m468-83gw, minimist GHSA-vh95-rmgr-6w4m, debug GHSA-gxpj-cx7g-858c, golang.org/x/text GHSA-69ch-w2m2-3vjp, log4j-core GHSA-jfh8-c2jp-5v3q, each as hand-checked in `tests/expected/ghsa-checked.toml`. Ecosystems: npm (14 repos), Go (2), Maven (1).

## Counts on the hold-out set

| Agent | Runs | Matched the label | Model, date |
|---|---|---|---|
| Triage Analyst | 15 (5 cases x 3) | not_run | needs `GROQ_API_KEY` |
| Challenger | 12 (4 cases x 3) | not_run | needs `GROQ_API_KEY` |

## Offline checks (scripted models)

Every case builds its repo and run and passes through the harness with status ok or masked; the egress case masks both planted keys and stores neither; with masking switched off the leak check reports both; counts are per agent and split.
