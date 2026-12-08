# Design changelog

## v3.19 (8 Dec 2026)

Phase 7 browser checks; one owner decision (2026-12-08).

| Area | Change |
|---|---|
| Tools | Playwright for Python (dev only) drives the installed Edge; `scripts/ui_check.py` checks overflow, focus rings and 44px targets on a stored run (owner, D78) |
| UI | compact run line on step pages, finding page led by the advisory title with a labelled priority score, step notes under the step heading, focus kept in the A1 list after a decision (B-087 to B-089, B-091) |
| Sandbox | relock notes name the repository root instead of `.` (B-090) |

## v3.18 (8 Dec 2026)

Phase 7 run API and frontend; one owner decision (2026-12-07).

| Area | Change |
|---|---|
| Steps | `steps/sequence.py` runs s1 to s8 for `guardian run` and the run API; a raising step is failed, later steps `not_run`, s8 still runs |
| API | `/api` prefix; `api/routes_runs.py` (start, list, read runs, step files, events as SSE, evidence, raw, reports, paths, settings, preflight); one background worker; older runs get counts and summaries from their step files through `sequence.describe` (D76) |
| Run folder | `events.jsonl`: progress events; agent calls mirrored from their audit events by `agents/recorder.py` (D76) |
| UI | product frontend in top-level `frontend/` (Vite, React, TypeScript, react-router; own tokens), served by `guardian ui`; replaces `guardian/ui/` (owner, D77) |

## v3.17 (8 Dec 2026)

Phase 6 hold-out eval finding; no owner decision.

| Area | Change |
|---|---|
| Agents | an output the provider rejects after its one retry, on a turn with tools, gets one more request with the tools withdrawn and the final-answer request; the R6 repair request offers no tools (B-076) |

## v3.16 (7 Dec 2026)

Phase 6 more agents; three owner decisions.

| Area | Change |
|---|---|
| Agents | Package Inspector and Upgrade Reviewer built (`agents/packages.py`); archives fetched by code into `raw/fetched/`, agents read only those copies; package text never supports `benign` or `low` (R7) |
| Budget | `[agents] review_max = 5`, majors first, then by finding score; unreviewed count noted; worst case adds `review_max` (owner, D73) |
| Steps | the plans step runs before the agent stage; reviews in `steps/s5.json` keyed by plan id, shown in the report; plan and approval code never read them (owner, D74) |
| Plugin contract | new hook `base_version`: base ref lockfile version, else the release before, else none (owner, D75) |
| Structure | capped archive reads in `core/safety.py`; `core/fetch.py` downloads and hashes only |

## v3.15 (7 Dec 2026)

Phase 6 Python plugin; one owner decision.

| Area | Change |
|---|---|
| s3 | Grype on a purl list for components no Syft artifact covers, same snapshot, label `grype-purls`; s6 never counts those findings fixed from a Syft rescan (owner, D72) |
| Python plugin | requirements, PEP 621 and Pipfile pins inventoried with lines and gaps; index-URL credential secrets; R1-only import search; `replace_line` plans for `==` pins, manual otherwise; no relock, pip config moved aside and index options stripped; s6 `pip install --user --isolated`, wheels only with scripts off, offline pytest |
| Plugin contract | the generic `kind_of` skips files under `vendor_dirs` (`PackageType.vendored`); npm and Python drop their own copy of that check |

## v3.14 (7 Dec 2026)

Phase 5 (remediation, approval API, sandbox), decided while building it within DESIGN.md sections 3, 5, 8 and 9.

| Area | Change |
|---|---|
| Plans | `steps/s5_plans.py` writes `steps/plans.json`; lowest fix from fixed versions, never a downgrade; manual plans for no fix, no single fix, no plugin, specs v1 cannot rewrite, and secrets |
| Edits | `core/edits.py`: `json_set`, `replace_line`; `toml_set` deferred (no v1 plan edits TOML) |
| Gates | A1 by `plan_hash`, A2 by `set_hash` through `api/routes_approval.py`; sets write-once in `raw/sets/<id>/`; latest decision stands; approval lapses on a changed plan |
| Dependencies | FastAPI 0.165.2, uvicorn 0.55.0 pinned; `guardian ui` on 127.0.0.1 (D71) |
| Sandbox | `core/sandbox.py` hardened `docker run` (non-root, read-only root plus tmpfs, cap-drop ALL, no-new-privileges, limits, no pull, one bind mount, no socket, digest-pinned image); exit 125 and no Docker are `not_run` |
| s6 | `guardian step s6`: set_hash refusal, files byte for byte, install, build, tests offline, rescan on s3's snapshot, code verdict, per-plan retries after FAILED; `guardian run` records s6 `not_run` with the reason |

## v3.13 (7 Dec 2026)

Owner decisions on models, free tiers only.

| Area | Change |
|---|---|
| Models | Triage on Groq `openai/gpt-oss-120b`, Challenger on Groq `qwen/qwen3.8-27b` (D69); B-047 closed |
| Models | Gemini free tier as an always-on fallback, owner accepts its data terms; calls it answered are flagged (D70) |
| Models | DeepSeek unused: prepaid only |

## v3.12 (6 Dec 2026)

First live agent calls (Groq free tier) and the hold-out eval on two candidate models.

| Area | Change |
|---|---|
| Model client | 429 waited out (3 tries, 90 s); 400 `tool_use_failed` and `output_parse_failed` retried once; error code kept, message never (B-046, B-048) |
| Agents | Tools withdrawn on the last turn with a request for the answer (B-049); final answer recorded (B-050); quote matching ignores line prefixes and typographic marks (B-051) |
| Model | `llama-3.3-70b-versatile` retired on Groq (B-047); pin left for the owner; eval runner `--model` |

## v3.11 (6 Dec 2026)

Agent harness (phase 4), decided while building it within DESIGN.md section 7.

| Area | Change |
|---|---|
| Agents | `run_agent(spec, task, env)`; the task lists the evidence ids it may cite; tool results become `agent_tool` evidence (section 7) |
| Agents | Egress scan with `redact.mask()` then Gitleaks stdin, `--ignore-gitleaks-allow`, fail closed (D66) |
| Agents | Budget semantics per request (D67); replay cache key ignores the random boundary, `.cache/replay/` (D68) |
| Plugins | `agent_tools(ctx) -> list[AgentTool]`; optional `vendor_dirs` field marks a package's own text (section 6) |
| Report | s5 opinions shown under each finding as "AI opinion" (R14) |

## v3.10 (6 Dec 2026)

Owner asked for the open phase 3 items to be decided before phase 4.

| Area | Change |
|---|---|
| Detection | Typosquat age rule: a lookalike older than the popular name it resembles is noted, not flagged (Task 2, D65; B-039) |
| Detection | npm change rules (suspicious update, install script added) stay deferred until `--base-ref` runs are used (PR mode, phase 7) |
| History | Commit `2c5f428` keeps the made-up placeholder B-038 removed from the files: never pushed, not a credential, no history rewrite |

## v3.9 (6 Dec 2026)

Owner answers at the start of phase 3 (npm plugin).

| Area | Change |
|---|---|
| Scoring | Reachability R0 and R1 only in v1; R2 and R3 wait for an advisory source naming functions (Task 3, D61) |
| Scoring | Package signal exposure production 0.8, dev 0.3, `[score.kinds.signal.exposure]` (Task 3, section 10) |
| Detection | Typosquat list from `npm-high-impact`, fetched once as data (D62) |
| Registry trust | Integrity check on every public-registry entry, cached under `.cache/fetch/`; only public names and versions sent (Task 4, section 9, D63) |
| Registry trust | "Weak integrity hash" is one signal per lockfile (D64) |
| Plugins | Hook signatures fixed in section 6; `inventory` returns components, edges and gaps; package signals carry purl and lockfile line (sections 6, 8) |

## v3.8 (27 Nov 2026)

Owner answers and probe findings at the start of phase 2b (leaks module).

| Area | Change |
|---|---|
| Scoring | Secret kind: severity labels at the vuln midpoints, `[score.kinds.secret.label_severity]`; exploitability prior 0.6 graded unknown, `[score.kinds.secret.priors]`; fix availability 1.0 heuristic (Task 3, section 10, D60) |
| Leaks | A capped history scan also runs the HEAD-only scan; Gitleaks 8.30.1 decodes by default (Task 2b) |
| Tests | `contract/test_secret_never_stored` covers every file Guardian writes; `src/` and `base/` are the analysed copies (Task 2b, section 11) |

## v3.7 (27 Nov 2026)

Owner answers before the phase 2a prioritise vuln module (s4 values the design left open).

| Area | Change |
|---|---|
| Scoring | No CVSS score: severity from the label at the midpoint of its CVSS 3.1 range, `[score.kinds.vuln.label_severity]` (Task 3, section 10) |
| Scoring | Vuln exposure dev 0.3, production 0.8, production and internet-facing 1.0, `[score.kinds.vuln.exposure]` (Task 3, section 10) |
| Scoring | Confidence shown with every score: the weight of factors not graded unknown; a scanner-chosen version caps version-dependent grades at inferred and is marked unconfirmed (D59) |
| Scoring | Reachability levels R0 to R3 (0.1, 0.5, 0.8, 1.0) from the plugin's source search, `[score.kinds.vuln.reachability]`; R0 only for a direct dependency and never for KEV; a transitive package with no import keeps the prior (Task 3, D12, D13) |
| Scoring | EPSS is the highest across a finding's CVEs; a CVE EPSS has no score for, or a feed that is off or failed, is unknown; band `info` below `low` (Task 3) |

## v3.6 (27 Nov 2026)

Owner review of the phase 2a vulnerability scan module.

| Area | Change |
|---|---|
| Safety | Design rule 9 and section 9: OSV-Scanner always `--no-resolve --no-call-analysis all` (D58). Found by the s3 probe: resolution used the network despite `--offline-vulnerabilities` (B-020); Go call analysis builds the analysed code (B-021) |
| Scoring | Every CVSS score stored with tool, source, version and vector; one chosen by a fixed publisher-first rule, no maximum across tools (D57, Task 3) |
| Scoring | KEV and EPSS are keyed by CVE: an advisory with no CVE has unknown exploitability, never 0 (Task 3) |
| Caches | OSV databases in a snapshot are never refreshed in place; missing ecosystems come through a staging folder (section 8) |
| Tests | Advisory known answers: scanner agreement checks matching and parsing only; a hand-checked GHSA subset is the known answer (section 11) |

## v3.5 (27 Nov 2026)

Owner decisions during phase 0 (tool setup).

| Area | Change |
|---|---|
| HTTP | `core/http.py` keeps "no cross-host redirects" as the default; an explicit per-call redirect map is allowed, used only by `scripts/setup_tools.py` for GitHub release assets (D55). Found by probing a real release download |
| Sandbox | Images named and pinned by digest: `node:22-bookworm-slim`, `python:3.11-slim-bookworm` (D56) |
| Agents | Default provider Groq, model `llama-3.3-70b-versatile` (D51, section 10) |
| CLI | `argparse` from the standard library, no CLI dependency (D1, section 5) |
| Packaging | `requirements.txt` exported from `uv.lock` as plain pins (no hashes), runtime only; a test keeps it in sync (section 5) |
| Safety | Design rule 9: OSV-Scanner also reads the repo's `.gitignore` (skips matched files); always `--no-ignore`; the config sweep plants a hostile `.gitignore` (B-007, found by the phase 0 probe) |
| Layout | `scripts/probe_tools.py` (phase 0 tool probe) added to section 5 |

## v3.4 (27 Nov 2026)

Owner decisions before the build.

| Area | Change |
|---|---|
| SBOM | Syft is the only SBOM tool: native JSON plus CycloneDX; SPDX output dropped; deps.dev off by default (D53) |
| Layout | Everything stays inside the workspace: tool binaries, caches (uv included), clones, runs, results (D54) |
| Results | `results/<NN>-<module>/` per module: `summary.md` committed, `raw/` git-ignored (D54); D52 points to it |

## v3.3 (26 Nov 2026)

Owner decisions before phase 0.

| Area | Change |
|---|---|
| Stack | Python 3.11 (installed runtime) instead of 3.12; uv for environment and `uv.lock`; ruff and mypy as dev checks (D1) |
| Approval | Minimal approval API (`api/app.py`, `api/routes_approval.py`) moves to phase 5 so design rule 6 holds from the first approval; the rest of the API stays in phase 7 (D50) |
| Agents | Model providers Groq and Gemini, DeepSeek optional, behind `core/llm.py`; `[agents] provider` added; provider hosts added to `[http] allowed_hosts`; R12 records the provider (D51) |
| Target | Analysis target only from the command line, nothing hardcoded; nodejs-goof pinned by commit for end-to-end checks; each module's result run kept (D52) |
| Docs | `docs/CODEMAP.md`, `docs/BUGS.md`, `docs/verification/` added to the section 5 tree |
| Phase 0 checks | Provider data-use terms and structured-output support added to section 17 |

## v3.2 (26 Nov 2026)

Two reviews of v3.1, every claim verified; decisions in `REVIEW_DECISIONS.md`.

| Area | Change |
|---|---|
| Hostile config | Rule 9 covers every tool: OSV-Scanner `osv-scanner.toml` (overridden by our `--config`), Syft and Grype configs (empty working directory, HOME and XDG, our `-c`), Gitleaks, npm and pip config |
| Validation | s6 installs the A2-approved lockfile as is with `npm ci`; it no longer regenerates it |
| Approval | A1 approves plan intent; the set lockfile is built once for A2; per-plan lockfiles only for FAILED retries |
| Secrets | Gitleaks report read from stdout; field allow-list (`Match`, `Message`, `Author`, `Email`, `Fragment` and `Secret` dropped); `.gitleaksignore` neutralised by scanning a no-checkout clone; own secret-severity map |
| Agents | `triage_top_n` plus a bounded Challenger rule; at least 10 eval cases per agent and a hold-out set; turns and tool calls defined |
| Structure | `core/registry.py` renamed `core/plugins.py`; `core/http.py` (httpx) added; sandbox hardening listed |
| Data | Shared dated vulnerability-database cache instead of one per run |
| Config | `[registries]`, `[plugin_settings.*]`, signal value tables split by meaning |
| Plan | Phase 2 split; minimum complete project is phases 0 to 5 |
| Docs | Reuse and prompt notes moved to private `notes/`; Chainguard link fixed; Task 6 Propose and Task 7 Report |

## v3.1 (26 Nov 2026)

**Fixes from the review of v3:**

| # | Change |
|---|---|
| 1 | Gate A split into A1 (each plan) and A2 (the combined set's hash). A conflict is two plans changing the same package. |
| 2 | Lockfile regeneration in the sandbox with repo registry config moved aside; `fetch.py` downloads from the configured registry and checks the registry's published integrity, never the lockfile's `resolved` URL |
| 3 | Gitleaks masking covers `Secret`, `Match`, `Message`; vendor prefix only; copy-scan fallback for ignore files |
| 4 | Supply-chain signals get their own scoring kind; config reshaped to `[score.kinds.*]` |
| 5 | Install-command checks belong to plugins via `build_file_signals` |
| 6 | s3 and s6 scan from local database copies |

**Smaller edits:**
- an explicit `s8_report` step;
- `core/binaries.py` rename;
- one owner per job for claims and masking;
- `agents/guards.py`;
- egress mask-and-continue;
- optional build command;
- Python v1 scoped to pinned requirements;
- "accepted not affected" defined;
- `example.invalid` fixture;
- phase 0 added;
- agents moved to phase 4.

## v3

Initial ecosystem-neutral design with plugin folders, four agents, rules R1 to R14, secrets detection and engineering decisions.
