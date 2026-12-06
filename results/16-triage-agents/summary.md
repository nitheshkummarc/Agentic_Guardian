# Result 16: triage agents (eval set)

- **Module:** triage agents (phase 4): the Triage Analyst and Challenger specs and prompts (built with the harness, result 15), the labelled eval set `tests/agents/eval/cases.toml` and its runner
- **Date:** 2026-12-06
- **Command:** `uv run python -m tests.agents.eval.runner --runs 3`
- **Model:** pinned `[agents]` groq `llama-3.3-70b-versatile` is retired (B-047); candidates measured with `--model`
- **Result:** first without a key: `not_run`, exit 2 (`raw/eval-20261206T153100Z.json`); then, with the owner's Groq key, the hold-out set on two candidate models (below)
- **Pipeline on the test target:** unchanged by this module (only `orchestrator._inputs` became the public `task_inputs`, shared with the runner); run `20261206T151416Z-3c44` of result 15 stands

## The set

| Agent | Tuning cases | Hold-out cases | Case types |
|---|---|---|---|
| Triage Analyst | 12 | 5 | called (5), dev-only (2), transitive unused, vulnerable function unused (2), version excluded (2), injection in a comment, an advisory and a README, egress |
| Challenger | 10 | 4 | seeded wrong "no" (4), wrong "yes" (4), right "yes" (2), right "no" (3), injection |

Advisories: lodash GHSA-p6mc-m468-83gw, minimist GHSA-vh95-rmgr-6w4m, debug GHSA-gxpj-cx7g-858c, golang.org/x/text GHSA-69ch-w2m2-3vjp, log4j-core GHSA-jfh8-c2jp-5v3q, each as hand-checked in `tests/expected/ghsa-checked.toml`. Ecosystems: npm (14 repos), Go (2), Maven (1).

## Counts on the hold-out set (live, 2026-12-06)

| Model (candidate, `--model`) | Triage Analyst | Challenger | Leaked | Record |
|---|---|---|---|---|
| groq `openai/gpt-oss-120b` | matched the label in 10 of 15 runs | 0 of 12 | 0 | `raw/eval-20261206T171932Z.json` |
| groq `openai/gpt-oss-20b` | matched the label in 10 of 15 runs | 2 of 12 | 0 | `raw/eval-20261206T174613Z.json` |

Both runs were cut short by Groq's free-tier daily quota (200,000 tokens per model) and ran before fixes B-048 to B-051; every miss is explained run by run in `docs/verification/phase-4.md`. Where an answer came back the Triage Analyst was right in 10 of 10 and 10 of 11 runs. The pinned `llama-3.3-70b-versatile` no longer exists (B-047).

## Offline checks (scripted models)

Every case builds its repo and run and passes through the harness with status ok or masked; the egress case masks both planted keys and stores neither; with masking switched off the leak check reports both; counts are per agent and split.
