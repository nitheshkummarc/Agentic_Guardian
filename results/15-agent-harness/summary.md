# Result 15: agent harness

- **Module:** agent harness (phase 4): `guardian/agents/` (harness, guards, claims, recorder, schemas, specs, knowledge, tools, orchestrator, prompts), `guardian/core/llm.py`, `guardian/steps/s5_investigate.py`, npm `agent_tools.py`, the AI opinion section of the report
- **Date:** 2026-12-06
- **Command:** `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261206T151416Z-3c44` (kept in `runs/`); `raw/` holds `s5.json` and `report.json`
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `.cache/db/2026-12-06/`
- **Model:** none. No `.env`, so `[agents] provider` groq has no key: s5 `not_run`, as the owner decided (live runs wait for keys)

## Key counts (goof)

| What | Count | Cross-check |
|---|---|---|
| s5 | `not_run`, 0 calls; note "agents not run: GROQ_API_KEY is not set" | shown in the report's steps table and AI line |
| Eligible findings | 324 vulnerabilities (8 signals never eligible) | `counts.eligible` |
| Worst case | 15 calls (5 triage, 5 challenges, 5 rebuttals) | `worst_case` |
| s4 | 332 scored (0 critical, 37 high, 282 medium, 13 low), equal to the B-039 run `20261206T140044Z-981f` finding by finding | score and band of all 332 compared |

## Scripted model on the same run (harness on real data)

A copy of the run in `.cache/p4-scripted/` with s5 run by a scripted model that calls `find_imports`, then `read_file` on the first import line, then answers; the Challenger agrees (`raw/scripted/`):

| What | Result |
|---|---|
| Selected | V0146 (80.7), V0215 (74.4), V0321 (74.3), V0322 (74.3), V0067 (72.6): the top 5 vulnerabilities by score |
| Calls | 10 (5 triage, 5 challenges: all at least `challenge_min_score` 65), all `ok`, 0 rebuttals; 4.0 s including every egress scan |
| V0215 (mongoose) | `find_imports` gave `mongoose-db.js:1`, `routes/index.js:2`; the claim cites the `read_file` evidence `E0720` (`src/mongoose-db.js#L1-1`) |
| Records | 10 files under `raw/agents/`, one audit event each, audit chain intact |
| Masked, dropped | 0 and 0 (goof's code holds no value the egress scan matches) |

## Change against the previous result (14-npm-plugin, B-039 follow-up)

- s5 added (`not_run` without a key); s1 to s4 unchanged, all 332 scores equal.
- The report gains the AI line ("AI opinion: none. No agent ran in this run") and the s5 row in the steps table.
