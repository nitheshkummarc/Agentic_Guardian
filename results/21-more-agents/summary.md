# Result 21: more agents

- **Module:** more agents (phase 6): Package Inspector and Upgrade Reviewer (`agents/packages.py`, both prompts, specs and schemas), the full roster in the orchestrator and its worst case with `review_max` (D73), the plans step before the agent stage and reviews in `steps/s5.json` and the report (D74), the `base_version` hook with the npm base ref and previous-release lookup (D75), npm `list_package_files`, `read_package_file` and `read_diff` over `raw/fetched/` copies, capped archive reads in `core/safety.py`
- **Date:** 2026-12-07
- **Tools:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1; database snapshot `2026-12-06`
- **Docker:** not installed; s6 is `not_run`
- **Agents:** off for this run (`[agents]` caps all 0 in a run config): the Groq free quota is kept for the hold-out evals of the full roster

## goof (the end-to-end target)

```
uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner --config <no-agents config>
```

Run `20261207T121143Z-1232`:

```
s1 ok, 2 manifests routed
s2 ok: 987 components, 1649 edges, 0 gaps
s3 ok: 324 vulnerabilities, 231 advisories, 0 secrets, 8 signals, database snapshot 2026-12-06
s4 ok: 332 scored (0 critical, 37 high, 282 medium, 13 low, 0 info), 1 in KEV
plans ok: 96 actionable, 6 manual (0 secrets), 39 major
s5 ok: 0 AI opinions, 0 inspections, 0 plan reviews, 0 agent calls
s6 not_run: waiting for Gate A2: no set approved yet; Docker not installed
note: 96 actionable plans not reviewed: review_max 0
```

Against result 20 (run `20261207T082918Z-a1eb`), compared one by one: the 987 components (purl, direct, dev, found_by), the 324 findings (purl, advisory, aliases, found_by, fixes, severity), the 8 signals (rule, target, purl, file, line), the s3 counts, the 332 priorities (finding, score, band) and the 102 plans (id, kind, package, target, major, `plan_hash`) are equal. The plans step now runs before s5 and its output is unchanged, `plan_hash` included (D74). s5 made no call; its note counts the plans the Reviewer would have had.

## What the new agents select on goof (default caps)

From this run's steps, with `[agents]` defaults (worst case 25 calls: `orchestrator.worst_case`):

| Agent | Selected |
|---|---|
| Package Inspector (`inspect_max` 5) | `kerberos@0.0.24` (S0007, score 63), `core-js@3.6.4` (S0005, 48), `fsevents@2.3.2` (S0006, 48), `nodemon@2.0.7` (S0008, 48): every `npm-install-script` signal. `npm-weak-integrity` (S0004) names no package and the CI and container signals (S0001 to S0003) never qualify (R1) |
| Upgrade Reviewer (`review_max` 5) | majors first, then by finding score: P0041 jquery 2.2.4 -> 3.5.0, P0058 mongoose 4.2.4 -> 6.13.13, P0101 y18n 3.2.1, 4.0.0 -> 4.0.1, P0025 ejs 0.8.8, 1.0.0 -> 3.1.10, P0022 diff 1.4.0, 4.0.2 -> 4.0.4 |

## The agents at work (offline)

goof is not run with live agents here (quota). The 28 new labelled cases in `tests/agents/eval/cases.toml` run the real task code offline: a mock registry serves synthetic archives, the flagged version and its base are fetched into `raw/fetched/`, changelogs are extracted, and a scripted model gives each label through the harness (`tests/agents/eval/test_eval.py`, 28 of 28 pass). The live hold-out counts per agent are recorded in `docs/verification/phase-6.md` as quota allows.

## raw/

`goof/` (`steps/`, `report.json`), `goof-cli.txt` (the CLI output), `mutations-agents.json` and `mutations-agents-retry.json` (break-to-prove lists) and `mutations.txt` (first-pass results).
