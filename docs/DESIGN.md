# Supply Guardian: design v3.19

Problem, solution, structure, agents and engineering decisions.
Ecosystem-neutral core, one plugin folder per ecosystem, npm and Python first, others added by dropping in a folder.

- **Status:** phases 0 to 5 done (phase 4 hold-out eval to re-run on the D69 models once quotas reset; phase 5 live s6 not_run until Docker is installed); phase 6 in progress (Python plugin and more agents built; hold-out evals of the full roster pending); phase 7 in progress (run API, product frontend); progress per phase in `docs/verification/`.
- **Sources last checked:** 26 Nov 2026.
- **History:** `CHANGELOG.md`. Review decisions with their evidence: `REVIEW_DECISIONS.md`.

## What changed from v3.18

| Change | Section |
|---|---|
| Playwright (Python, dev only) drives the installed Microsoft Edge for browser checks of the web app; `scripts/ui_check.py` checks page overflow at 360 and 1440px, focus rings and 44px targets on a stored run, read only (owner, D78) | 5, 13 |

## What changed from v3.17

| Change | Section |
|---|---|
| One step sequence (`steps/sequence.py`) serves `guardian run` and the run API; a step that raises is recorded failed, the steps after it `not_run`, and s8 still runs | 4, 5 |
| Run API under `/api` (`api/routes_runs.py`): start a run in a one-at-a-time background worker, read runs, stored step files, evidence, raw files and reports; progress in `runs/<id>/events.jsonl`, streamed as server-sent events (D76) | 5, 8, 13 |
| Product frontend in the top-level `frontend/` folder (Vite, React, TypeScript, react-router; own design tokens, no UI kit), built once and served by FastAPI; replaces `guardian/ui/` (owner, D77) | 5, 13 |

## What changed from v3.16

| Change | Section |
|---|---|
| A provider that still rejects the model's own output after its one retry (`tool_use_failed`, `output_parse_failed`) on a turn with tools gets one more request with the tools withdrawn and the request for the final JSON; the R6 repair request offers no tools (B-076: gpt-oss-120b on Groq sends its answer as a call to an unknown tool `json`) | 7 (R6, R10) |

## What changed from v3.15

| Change | Section |
|---|---|
| Package Inspector and Upgrade Reviewer built (`agents/packages.py`): code fetches each archive into `raw/fetched/<name>@<version>.tgz` (registry hashes checked), agents read only those copies; a package's README, changelog or description is self-description, never evidence for `benign` or `low` (R7) | 5, 7, 8 |
| The Inspector diffs against a base version: the `--base-ref` lockfile's version when it differs, else the release published before (registry metadata, `version_key` order), else "no base version" (new hook `base_version`, D75) | 6, 7, 13 D75 |
| `[agents] review_max = 5` caps Upgrade Reviewer calls: major upgrades first, then the highest finding score; the unreviewed count is a note. Worst case = `triage_top_n` + `inspect_max` + 2 x min(`challenge_max`, `triage_top_n` + `inspect_max`) + `review_max` (D73) | 7, 10, 13 D73 |
| The plans step runs before the agent stage; reviews are stored in `steps/s5.json` keyed by plan id and shown in the report the A1 reviewer reads, beside each plan id; plan and approval code never read them (R8, D74) | 4, 7, 8, 13 D74 |
| Capped archive reads (`members`, `read_member`) live in `core/safety.py`; `core/fetch.py` downloads and hashes only | 5, 9 |

## What changed from v3.14

| Change | Section |
|---|---|
| s3 runs Grype a second time, on `raw/plugin-purls.txt`, for components no Syft artifact covers (plugin-only pins such as PEP 621 and Pipfile), on the same database snapshot; its findings carry the tool label `grype-purls`, so s6 never counts them fixed from a Syft-based rescan (D21) | 3 (Task 1, Task 2), 8, 13 D72 |
| Python plugin (`packages/python/`): `requirements*.txt` (and any `.txt` in `requirements/`, `-r` includes followed), PEP 621 `[project]` and `Pipfile` pins inventoried with direct, dev and line; unpinned, URL, editable and constraint lines are gaps with reasons; `vendor_dirs` for virtual environments and site-packages; index URLs with credentials are `pip-index-credentials` secrets; import search gives R1 only (a distribution's module name can differ, so never R0); `replace_line` plans for `==` pins, manual plans with the Task 4 reasons (plus "pinned with --hash" and "not pinned with =="); no relock (pins are the lock): `pip.conf`/`pip.ini` moved aside and index options stripped in the set's copy; s6 installs with `pip install --user --isolated` from the configured index, wheels only while `[sandbox] scripts` is off, `pytest` offline when listed | 3 (Task 4, Task 5), 5, 6 |
| The generic `kind_of` never routes a file under the plugin's `vendor_dirs` (`PackageType.vendored`); plugins no longer repeat that check | 6 |

## What changed from v3.13

| Change | Section |
|---|---|
| Plans are written by `steps/s5_plans.py` to `steps/plans.json` (code only, R8); a plan's target is the lowest published fix, at or above every installed version, that leaves no later fix in its major for any advisory (fixed versions only, no ranges; s6's rescan confirms) | 3 (Task 4), 5, 8 |
| `core/edits.py` builds `json_set` and `replace_line`; `toml_set` waits for a plan that edits TOML (no v1 plan does) | 5 |
| Gate A over HTTP (`guardian ui`, 127.0.0.1): A1 decides one plan by `plan_hash` (approve, reject or defer; manual plans acknowledge only; a plan conflicting with an approved one is refused); `POST /runs/{id}/sets` builds the set from the standing A1 approvals into write-once `raw/sets/<id>/` (files, `patch.diff`, `set.json`); A2 decides the set by `set_hash`, refused unless the set is `prepared`, its stored files still hash to it, and every plan in it is still approved. The latest decision per plan or set stands; an approval lapses when its plan's hash changes | 3 (Task 4), 8, 9, 13 D71 |
| s6 (`guardian step s6 --run <id> --set <A000N>`): refused unless A2 approved the set's exact `set_hash` and its stored files still hash to it; a fresh copy plus the set's files byte for byte; per project `npm ci` (network on, scripts off; install scripts declared give `warn`), build when scripted, `npm test` with no network; the installed lockfile must still equal the A2 file; rescan with Syft, Grype and OSV-Scanner on s3's recorded snapshot only. Docker exit 125 (could not run the container) and a missing Docker CLI are `not_run`. On FAILED with more than one plan, each plan is retried alone with its own relocked lockfile (`retries`, never shipped). `guardian run` records s6 `not_run` with the reason (no set approved yet; "Docker not installed"). Repo `.npmrc` files are moved out of the throwaway copy before relock and install, and each is a set note naming its registry host | 3 (Task 5), 9 |

## What changed from v3.12

| Change | Section |
|---|---|
| Owner (2026-12-07), free tiers only: every agent on Groq `openai/gpt-oss-120b`; the Challenger on another model family, Groq `qwen/qwen3.8-27b` (`challenger_provider`, `challenger_model`), so the two agents do not share one model's blind spots | 7, 10, 13 D51, D69 |
| Owner (2026-12-07): a fallback model answers any request the agent's own model failed (`fallback_provider` gemini, `fallback_model`), always on once a `GEMINI_API_KEY` and a model id are set. The owner accepts that Gemini's free tier may use prompts for training and human review; every call it answered is listed in the run and flagged in the report | 7, 9, 10, 13 D70 |
| DeepSeek stays optional and unused: its API needs a prepaid balance | 13 D51 |
| Each agent call records `answered_by`, the model(s) that really answered | 7 (R12, R13) |

## What changed from v3.11

| Change | Section |
|---|---|
| Provider errors: HTTP 429 is waited out as the server asks (at most 3 times, 90 s in total); a 400 whose code says the provider could not parse the model's own output (`tool_use_failed`, `output_parse_failed`) is retried once, and if it still fails on a turn with tools the harness asks once more with the tools withdrawn (B-076); only the short error code is kept, never the message | 7, 9 |
| On the last allowed turn, or once `max_tool_calls` is used, the harness withdraws the tools and asks for the final JSON; a tool call then is `budget` and no tool runs | 7 (R10) |
| The record keeps the model's final answer as written (R12); quote matching ignores a copied "N: " prefix and typographic dashes and quotes | 7 (R7, R12) |
| The pinned Groq model `llama-3.3-70b-versatile` no longer exists (B-047); the eval runner takes `--model` to measure a candidate without changing the pin | 7, 13 D51 |

## What changed from v3.10

Earlier changes are in `CHANGELOG.md`.

| Change | Section |
|---|---|
| The harness entry point is `run_agent(spec, task, env)`: `env` carries the run context, plugins, the model (None gives `not_run` with the reason) and the stage deadline | 7 |
| The task document lists the evidence ids the agent may cite (`evidence`: id to kind and ref); every tool result is stored as an `agent_tool` evidence record and starts with its id, so claims can cite what the agent read | 7 |
| Egress scan (R2): `redact.mask()` first (private key blocks, vendor-prefixed tokens), then Gitleaks stdin mode with our config and `--ignore-gitleaks-allow` on every untrusted text sent (task document, each tool result); the scan failing or a hit surviving masking blocks the call (fail closed) | 7, 13 D66 |
| Budgets (R10): `max_input_tokens` caps each request (estimated at 4 characters per token, checked before sending); `max_output_tokens` is the per-request output cap and an answer cut by it is `budget`; the repair attempt (R6) counts as a turn | 7, 10, 13 D67 |
| Replay cache (R12) in `.cache/replay/`, keyed by provider, model, settings and messages with the random boundary blanked, so a replay matches the same request under any boundary | 7, 8, 13 D68 |
| A package's own text (R7) is any file under a plugin's `vendor_dirs` (npm: `node_modules`, `bower_components`); `PackageType.vendor_dirs` joins the plugin contract as an optional field. A safety conclusion resting only on such evidence is dropped | 6, 7 |
| `agent_tools(ctx) -> list[AgentTool]`; `AgentTool`, `ToolOut` and `ToolRefused` live in `core/base.py`; npm gives `find_imports` and `find_call_sites` (`read_package_file` arrives with the Package Inspector, phase 6) | 6 |
| s5 writes `steps/s5.json` (`S5Result`: opinions, provider, model, worst case, call counts); the report shows each opinion under its finding, labelled "AI opinion", with cited evidence, dropped claims and the masked count | 7, 8 |

## 1. The problem in plain terms

A modern app is mostly code the team did not write: npm modules, Python packages, Docker base images, CI actions. Any of them can be:
- **a library with a known bug** (a CVE);
- **a package that was swapped or poisoned** (typosquat, hijacked update, malicious install script);
- **a risky build setup** (`FROM :latest`, unpinned GitHub Actions, `curl | sh`).

A fourth risk sits in the repo itself: a key, token or private file committed by mistake.

Teams cannot see all of it, cannot tell which findings matter, and fixing one often breaks something else.

The hackathon statement asks for an agentic AI that can discover, detect, prioritise, remediate and validate these risks. This project turns that into a repo-level tool that works for any ecosystem and does not let the AI make unchecked claims.

## 2. The problem broken into tasks

| # | Task | What it means | Why it is needed | Pipeline step |
|---|---|---|---|---|
| 1 | Discover | List every component and how it connects (SBOM plus dependency graph) | You cannot judge what you cannot see; direct vs transitive changes the fix | s1 intake, s2 inventory |
| 2 | Detect | Find known vulnerabilities, suspicious signals and leaked secrets | Known CVEs and non-CVE threats need different detectors | s3 risks |
| 3 | Prioritise | Rank findings by real risk, not by severity alone | Hundreds of findings are normal; a team can fix only a few | s4 prioritise |
| 4 | Remediate | Propose a concrete, reviewable fix | A report without a fix is not actionable; fixes must be approved by a human | s5 investigate, Gate A1, Gate A2 |
| 5 | Validate | Prove the fix worked and broke nothing | A fix that fails tests or leaves the CVE in place is worse than no fix | s6 sandbox, Gate B |
| 6 | Propose (optional) | Offer a verified fix as a draft pull request | Teams review changes as PRs; the tool must never merge | s7 PR |
| 7 | Report | Show everything, fixed or not | The result must be readable by people and machines | s8 report |

## 3. Task by task: evidence, options, choice, trade-offs

### Task 1: Discover

- **Why:** every later step reads this inventory.
- **Comparable work:**
  - SBOM generators such as Syft, with CycloneDX or SPDX output, are the standard pattern.
  - OSV-Scanner supports 11+ language ecosystems and 19+ lockfile types, so one scanner layer can serve many ecosystems.
  - Its fix command resolves the full transitive graph through deps.dev.
- **Options:** (A) Syft only; (B) Syft plus a per-ecosystem resolver; (C) own parsers per ecosystem.
- **Choice: B.**
  - Syft gives a generic SBOM for any ecosystem it knows.
  - A plugin improves it: direct and dev flags, lockfile line numbers, transitive edges.
  - deps.dev is an opt-in resolver for missing transitive edges, off by default. Those edges are labelled "resolved by deps.dev, not from a lockfile".
  - **One SBOM tool (D53):** Syft is the only SBOM generator. One run writes native JSON (file locations) and CycloneDX (the exchange format). SPDX is not produced; CycloneDX meets the SBOM requirement.
- **Trade-off:**
  - Syft's capability table lists its Java `pom.xml` cataloger at depth Direct.
  - Its `java.use-network` setting enables enrichment such as parent POMs and licence data.
  - So a generic Maven run has few edges, and `direct = None` where Syft cannot tell. This is stored as unknown, never guessed.
- **Known Syft behaviours from earlier work** (Syft 1.57.2, 23 Nov 2026; phase 0 acceptance checks on the pinned version):
  - One run writes both native JSON and CycloneDX.
  - An unpinned `requests>=2.0` in `requirements.txt` was silently dropped; the coverage record must catch manifest entries with no component.
  - A Go project with only `go.mod` gave components but no edges.
  - CycloneDX contains `file` components with no purl; filter by type.
  - File locations are in native JSON (`artifacts[].locations[].path`), not CycloneDX.
  - npm dev dependencies are excluded unless `SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true`.

### Task 2: Detect

- **Why:** CVE databases miss threats that have no CVE. A malicious package is working code doing what its author intended and rarely gets a CVE, so no CVE-based queue ranks it (Socket).
- **Comparable work:**
  - **Zahan et al.** (NC State University and Socket) pre-screened files with static analysis before an LLM read them.
    - This cut the files the LLM had to read by 77.9% and the cost by 60.9% (GPT-3) and 76.1% (GPT-4).
    - The same study reports false negatives (the LLM missing real malicious code) and notes that ground truth is incomplete.
    - It also saw the weaker model hallucinate on near-empty files.
  - **GuardDog**, Datadog's open-source scanner, runs Semgrep source rules and metadata heuristics (typosquatting, npm install scripts) on PyPI and npm packages.
- **Options:** (A) CVE scanners only; (B) scanners plus deterministic rules; (C) B plus an LLM reviewer on triggered cases.
- **Choice: C, rules first.**
  - Grype and OSV-Scanner results are merged by alias overlap, so a CVE found by only one of them stays visible.
  - The LLM reads only what a rule flagged.
  - Change rules (new package, suspicious update, install script added) need a base ref, which s1 takes as input. Without one they do not run.
  - A typosquat is a lookalike of a popular name published after it; a lookalike that predates every popular name it resembles is noted, not flagged (D65).
  - Our own code reads fetched archives as text, with safe extraction, and never runs them.
  - GuardDog is not in the first version. When added, it runs inside the sandbox, because its maintainers have published advisories for crafted packages that could read or write files.
- **Trade-off:**
  - Rules miss novel attacks and give false positives, and a prescreen can hide a file the rules did not flag.
  - The LLM cannot fix that, so its output is an opinion, never a verdict.

### Task 2b: Detect leaks in the repo's own files

**Scope:** explicit security leakage only:
- secrets and credentials committed in files or git history;
- private-key and credential files;
- tokens in package-manager config;
- secrets in Dockerfiles and CI workflows.

**Not covered:** bugs in your own code (injection, XSS), infrastructure misconfiguration, personal data.

- **Why:** a leaked credential is exploitable with no CVE and no vulnerable package, and deleting the file does not remove it from git history.
- **Comparable work:**
  - **Gitleaks** matches regex and entropy rules over files and git history; in git mode it scans the whole history by default.
    - It has `git`, `dir` and `stdin` modes.
    - The project describes itself as feature-complete, with future releases being security patches only.
  - **TruffleHog** adds live verification, which sends each candidate to the provider's API. Its example JSON output includes the raw secret; its licence was AGPL-3.0 in the old release documented.
- **Options:** (A) Gitleaks only; (B) plus TruffleHog with verification off; (C) either with live verification.
- **Choice: A in the first version; B later and optional.** Live verification stays off for good, because it sends the secret to a third party.

**The analysed repo must not control the scanner.** Checked against the Gitleaks source:

| Repo-controlled input | Gitleaks behaviour | What the wrapper does |
|---|---|---|
| `.gitleaks.toml` in the repo | used only when no `--config` and no `GITLEAKS_CONFIG*` env is set; never merged | always pass `--config config/gitleaks.toml`; the clean env drops `GITLEAKS_*` |
| `gitleaks:allow` comments | honoured unless `--ignore-gitleaks-allow` | always pass `--ignore-gitleaks-allow` |
| `.gitleaksignore` | **always** loaded from the scanned source root, from the `-i` path and from the working directory (the `-i` default is `.`); no flag disables it | run from an empty working directory; `-i` points at an empty directory we own; the scanned source never contains the repo's file (next block) |

**How the scanned source avoids the repo's `.gitleaksignore`:**
- **History mode** (the default, `scan_history = true`):
  - Make `git clone --no-checkout --shared <snapshot> <scan dir>`. It has no working-tree files and shares objects, so it costs almost no I/O.
  - Run `gitleaks git <scan dir>`.
  - Git mode scans every commit's patch, so content at HEAD is covered when the whole history is scanned. With `max_history_commits` reached, Gitleaks scans only the newest commits, and a secret added earlier but still at HEAD would be missed, so a capped scan also runs the HEAD-only mode below (found by the phase 2b probe).
- **HEAD-only mode:** make a sparse checkout of the snapshot that excludes `/.gitleaksignore`, then run `gitleaks dir`.
- **Phase 0 confirms** that `gitleaks git` works on a no-checkout clone, and that a planted `.gitleaksignore`, `.gitleaks.toml` and `gitleaks:allow` hide nothing.

**Reading the output without storing the secret:**
- **No file on disk:** the report goes to stdout (`-r - -f json`; the format must be given because it is otherwise inferred from the file extension) and is read from the pipe.
- **Field allow-list:** the wrapper keeps only RuleID, Description, File, StartLine, EndLine, StartColumn, EndColumn, Commit, Date, Tags, Fingerprint, Entropy and Link.
  - Every other field is dropped: `Match`, `Message` (the commit message), `Author`, `Email`, `Fragment`, and any field a future version adds.
  - `Secret` is read once to derive the vendor prefix, then discarded.
  - `Line` is already excluded from JSON by Gitleaks (`json:"-"`).
- **Masking rule:** show a known non-secret vendor prefix (`AKIA`, `ghp_`, `xoxb-`) when the rule has one, otherwise nothing. No hash of the secret is stored, because hashes of low-entropy secrets can be guessed.
- **Proof:** a planted-secret test shows the value appears in no file Guardian writes under `runs/<id>/` (`src/` and `base/` are the analysed copies themselves; the scan clone is deleted after the scan).
- **At HEAD or history only:** while `Secret` is in memory, the wrapper checks whether the file at HEAD still contains it; only the yes or no is kept.

**Other places:**
- `rules/files.py` flags committed `.env`, private-key and credential files by name, and secrets in Dockerfile `ARG`/`ENV` and workflow files.
- Plugins add ecosystem files through the `leaks()` hook (npm `.npmrc` tokens, Python index URLs with credentials).
- A shallow clone is reported as "history not scanned". `max_history_commits` and `--max-target-megabytes` bound the work.

**Trade-offs:**
- Pattern scanners give false positives (tests, examples) and miss secrets that match no rule; Gitleaks 8.30.1 decodes encoded text by default (`--max-decode-depth` 5, checked 2026-11-27), and commit messages are not scanned.
- Without live verification the report says "may be active", never "is active".
- Dropping `Match` means a reviewer opens the file at the stored line to see context.
- The fix is always manual: rotate or revoke first, then consider removing it from history. The tool never rewrites history, never opens the sandbox and never opens a PR for a secret finding.

### Task 3: Prioritise

- **Why:** CVSS alone over-flags. Socket ran `npm audit` on a nine-package lockfile and got 77 advisories: 38 rated high or critical, 4 with an EPSS of 0.10 or more, and none in CISA KEV.
- **Comparable work:**
  - Socket recommends gating on reachability first, treating known exploitation as a hard override, sorting the rest by EPSS and using CVSS only for ties.
  - A research framework that chains KEV, EPSS and CVSS reports about 95% less urgent work, and describes EPSS as the probability of exploitation within 30 days. OX Security calls KEV "reactive: it's based on known incidents".
  - Socket's own reachability builds a call graph and reports a finding as reachable when it cannot prove otherwise.
- **Options:** (A) CVSS only; (B) strict order (reachability, then KEV, then EPSS, then CVSS); (C) weighted score with explicit overrides.
- **Choice: C**, with one formula per finding kind.
  - **Why not B:** a strict order that puts reachability first breaks when reachability is unknown, which is the case for every ecosystem without a plugin.

Every factor is a value from 0 to 1 with a grade: verified, heuristic, inferred or unknown. An unknown factor uses its prior and lowers confidence. Bands are shared by all kinds, and a calibration test checks that each kind lands where intended.

**Kind `vuln`** (dependency vulnerabilities):
- **Formula:** `30 severity + 25 exploitability + 20 reachability + 15 exposure + 10 fix_availability`.
- **Severity:** the chosen CVSS base score over 10 (D57), graded verified; the publisher's label when no tool gives a score, graded heuristic, valued at the midpoint of its CVSS 3.1 range (`[score.kinds.vuln.label_severity]`: critical 0.95, high 0.8, medium 0.55, low 0.2); the prior when neither exists. All scores stay on the finding with their CVSS version and vector.
- **Exploitability:** KEV (a hard fact, 1.0) and EPSS (a probability, the highest across the finding's CVEs), both graded verified. Both are keyed by CVE: an advisory with no CVE, a CVE EPSS has no score for, or a feed that is off or failed is unknown (prior, lower confidence), never 0.
- **Reachability:** a level from the plugin's import and call-site search, graded heuristic (`[score.kinds.vuln.reachability]`): R1 the package is imported 0.5; R2 the function the advisory names is used 0.8; R3 that function is called inside a request handler with user input 1.0; R0 no app file imports the package 0.1, only for a direct dependency and never for a KEV-listed finding. A transitive package with no import, an ecosystem without a plugin, or no search keeps the prior, graded unknown. **v1 assigns R0 and R1 only** (D61): no advisory source names the affected function for npm, so R2 and R3 wait for one.
- **Exposure:** from the inventory's dev flag (`[score.kinds.vuln.exposure]`): dev-only 0.3; production 0.8; production plus `internet_facing` 1.0; unknown uses its prior.
- **Confidence:** the sum of the weights of factors not graded unknown (0 to 100), shown next to every score, so each unknown factor lowers it (D59).
- **Version chosen by the scanner** (`version_source = "scanner"`, no installed version matched): the finding is possible, never confirmed. Severity, exploitability and fix availability depend on the version, so their grade is at most inferred and they do not count toward confidence (the installed version is unknown); s4 and the report mark the finding unconfirmed (D59).
- **Band below `low`:** `info`.
- **Overrides:**
  - A reachable (R1 to R3) KEV-listed finding gets a Critical floor.
  - A KEV-listed finding with unknown reachability gets at least High.
- **Import-search cap:**
  - Applies only when the package is a direct dependency and no import is found (R0).
  - At most Medium, graded heuristic, and never for a KEV-listed finding.
  - Import search cannot prove absence (dynamic `require()` exists), and a transitive package is imported by its parent, not by the app.

**Kind `secret`:**
- **Formula:** `40 severity + 20 exploitability + 30 exposure + 10 fix_availability`. There is no reachability factor.
- **Severity:** from our own map `rules/secret_severity.toml`, keyed by Gitleaks rule id (and our `rules/files.py` rule ids), with a default of medium, graded heuristic. Gitleaks rules have no severity field. Labels take the vuln midpoints (`[score.kinds.secret.label_severity]`).
- **Exploitability:** the prior 0.6, graded unknown: a leaked credential may still work, and live verification is off for good (D7).
- **Fix availability:** 1.0, graded heuristic: rotating and removing a credential is always possible (manual plan, never auto-fixed).
- **Exposure:**

  | Where the secret is | Value |
  |---|---|
  | in HEAD | 1.0 |
  | only in history | 0.6 |
  | in a test or docs path | 0.2 |

**Kind `signal`** (no-CVE supply-chain findings: typosquat, install script, suspicious update, non-registry source, integrity mismatch, Dockerfile and CI rules):
- **Formula:** `35 severity + 25 exploitability + 15 reachability + 15 exposure + 10 fix_availability`.
- **Severity:** a per-rule base value. Plugin rules take it from the plugin's `rules.toml`; repo rules from `guardian/rules/rules.toml`. Graded heuristic.
- **Exploitability:** "pattern seen in real attacks" (0.6) versus hygiene (0.3), graded heuristic. Each rule declares which.
- **Reachability:**
  - CI and Dockerfile findings: 1.0, verified.
  - Package findings: production 0.8 or dev 0.3 from the inventory; unknown uses the prior.
- **Exposure:**
  - CI: 1.0, because the runner holds credentials.
  - Container: 0.6.
  - Package: production 0.8 or dev 0.3 (`[score.kinds.signal.exposure]` `package_prod`, `package_dev`); unknown uses the prior.
- **Fix availability:** 1.0 when pinning, removing or restricting is possible.

**Trade-offs:**
- Weights and base values are judgement calls, so every score shows its factors and the values live in config.
- Reachability is import and call-site search, graded heuristic, never proof.

**Data:** KEV and EPSS are fetched at most once a day into a dated cache.

### Task 4: Remediate

- **Why:** the goal is a reviewable change, not advice.
- **Comparable work:**
  - OSV-Scanner's fix command has three strategies: in-place (lockfile), relax (relock from the manifest) and override (Maven `pom.xml`).
  - Documented support covers npm and Maven only, not Python.
  - The docs mark it experimental and say it may change or be removed in a minor release.
  - They warn that running it on untrusted projects can make the package manager execute scripts or follow external registries, and list known gaps such as npm overrides being ignored during resolution.
- **Options:** (A) wrap `osv-scanner fix`; (B) build own plans from advisory "fixed in" data; (C) B as the contract, with osv-scanner allowed to propose target versions.
- **Choice: C.** Every plan is a `Plan` with explicit edits and a hash.

**Plans:**
- **One plan per package:** the lowest version that fixes every advisory with a published fix on that package. Advisories with no fix are listed.
- **`plan_hash` covers the plan's intent:** package, from and to versions, targets and the manifest edits. The lockfile belongs to the set (A2), not to a single plan.
- **Proposing versions:** the npm plugin may use `osv-scanner fix` (in-place or relax) inside the sandbox to propose target versions.
- **Major version changes** are flagged. Plans change versions only; they do not adapt application code.
- **Manual plans** (no published fix, no editable pin, unsupported manifest, secrets) are acknowledged at A1, never approved, and never part of a set.
- **Python v1:**
  - Plans exist only for packages pinned with `==` in `requirements*.txt`.
  - A vulnerable transitive dependency that is not pinned there gets a manual plan: "transitive dependency not pinned in requirements".
  - `pyproject.toml`, `Pipfile`, `poetry.lock` and `uv.lock` are inventoried through the generic path and get manual plans with the reason "format not supported in v1".
  - The README support matrix lists this per file.

**Two-part approval (Gate A):**
- **A1, per plan:**
  - The human approves, rejects or defers each actionable plan by its `plan_hash`, with a name.
  - **Conflict** = two plans that change the same package (directly, or the same transitive package to different versions). Conflicts are flagged, and only one may be approved.
  - Plans that merely touch the same file are not a conflict.
- **A2, the set:**
  - Code builds the approved set in the sandbox: all approved edits plus **one** lockfile regenerated for the whole set, with the relock flags recorded.
  - It shows the combined diff and computes `set_hash` over the plan ids, their plan hashes, the combined patch (lockfile included) and the relock flags.
  - The human approves `set_hash` with a name. If the combined relock fails, A2 shows the error, and the human drops a plan and retries.
- **Per-plan lockfiles** are built only when a set FAILS in s6, to find which plan broke it. They are never shipped and need no approval.

**Registry trust:**
- **Why it matters:**
  - npm fetches a tarball from the lockfile's `resolved` URL and rejects it only if the hash differs, but the hash sits in the same untrusted file.
  - pnpm's 11.4 release notes describe this attack class: an attacker alters the lockfile and serves modified content at the referenced URL.
  - Chainguard notes that both the `resolved` entry and npm's `replace-registry-host` setting determine where npm downloads a tarball.
  - A project `.npmrc` is a real config source (OWASP npm cheat sheet).
- **Relock:**
  - Runs only in the sandbox.
  - Every repo-level registry config is moved aside in the throwaway clone first. npm: all `.npmrc` files, which can also hold scoped registries and tokens. Python: `pip.conf` and index lines in requirements files.
  - The run uses the configured registry and a clean user config.
  - Any custom registry found is recorded as a finding. A legitimate private registry is opt-in through `[plugin_settings.<name>] private_registries`.
- **`core/fetch.py`:**
  - Never uses the lockfile's `resolved` URL.
  - The plugin's `archive_ref()` asks the configured registry for the archive URL and the registry's published hashes for that name and version (npm: `dist.integrity` sha512 and `dist.shasum` sha1).
  - `fetch.py` downloads and checks the archive against the registry value.
- **Integrity comparison:**
  - Lockfile against registry uses the same algorithm, the strongest both sides have.
  - A mismatch is a signal finding: "lockfile integrity differs from the registry".
  - A lockfile entry with only a sha1 hash is an informational finding "weak integrity hash", not a tamper finding: one per lockfile with the count and the first names, the full list in its evidence record (D64).
  - Every lockfile entry from the public registry is checked; registry metadata is cached per name and version under `.cache/fetch/`, so a repeat run makes no calls. A failed query leaves that entry not checked (counted), never clean (D63).
  - **Privacy (D63):** a query sends only a public package's name and version. The project's own name, workspace members, entries with no `resolved` URL or resolved from anywhere but the configured registry, and scopes an `.npmrc` or `private_registries` maps to another registry are never queried; they are counted as not checked.
- **Check in phase 0:** a planted hostile `.npmrc` is ignored once moved aside.

**Trade-offs:**
- More code than wrapping the CLI, but one approval format for every ecosystem and no dependence on an experimental tool.
- Building the set lockfile needs Docker at A2. Without Docker, A2 shows "lockfile not prepared" and the set cannot be approved.
- In Snyk's VulnBump benchmark, 163 of 307 upgrade tasks needed more than a version bump, so expect FAILED or PARTIAL on major upgrades and flag them at A1.

### Task 5: Validate

- **Why:** only a rerun proves a fix.
- **Comparable work:**
  - VulnBump counts an upgrade as passing only if dependencies install, a fresh scan shows the vulnerabilities gone, the project builds and previously passing tests still pass.
  - In that benchmark, a general-purpose coding agent run without scan data failed at the rescan first in 107 of its 124 failures.
  - Snyk's Evo Remediation Agent (open preview) applies fixes in a hosted sandbox, checks builds, tests and rescans, and opens a PR it does not merge.
  - OSV's sample script remediates as much as it can without failing `npm run test`.
  - These numbers are vendor-reported. The lesson reused: rescan, build and tests are evidence the agent did not produce.
- **Options:** (A) tests only; (B) tests plus rescan; (C) B inside a locked-down Docker container.
- **Choice: C.** The s6 steps:
  1. **Check `set_hash`.**
  2. **Apply:** fresh clone, apply the A2 patch **including its lockfile, as is**. The lockfile is not regenerated, so s6 installs exactly what the human approved.
  3. **Install** with scripts off, using the relock flags recorded in the set (`npm ci --ignore-scripts`; wheels preferred for Python).
     - `npm ci` exits with an error if the lockfile and `package.json` disagree, instead of updating the lockfile. The sandbox image uses an npm version that enforces this.
     - A disagreement is an install `fail`.
  4. **Optional build.**
  5. **Tests** with the network off.
  6. **Rescan** with the same scanners on the same database snapshot.
  7. **Compare** before and after.
- **Install scripts:** a project that needs them gives `warn` and is installed in a disposable container with no secrets.
- **Same database snapshot:**
  - s3 downloads both databases into a shared, dated cache (`.cache/db/<date>/`, with OSV-Scanner `--offline --download-offline-databases` and Grype `db update` into a fixed cache directory). It records the snapshot id and hash in the run.
  - s3 and s6 scan only from that snapshot: OSV-Scanner with `--offline`, Grype with auto-update off.
  - s6 reads the snapshot id recorded by s3. If it is missing, the rescan is `not_run`. It never falls back to another snapshot.
  - Snapshots referenced by an open run are kept.
- **Offline limits:** for a manifest-only ecosystem (no lockfile), s3 records "transitive findings limited: offline snapshot, no lockfile".
- **Verdict (code, not AI):**

  | Result | When |
  |---|---|
  | FAILED | any check is `fail` |
  | PARTIAL | any check is `not_run` or `warn` |
  | VERIFIED | every check passes |

  An advisory counts as fixed only if a tool that reported it before also ran after, on the same snapshot.
- **On FAILED:**
  - Each plan in the set is retried alone with its own per-plan lockfile, to find the one that broke it.
  - Gate B never appears.
  - The UI shows the failing check and the packages named in the error, and returns to A2.
- **Trade-offs:**
  - Needs Docker and per-ecosystem images.
  - Offline databases are a download per ecosystem; offline mode loses transitive resolution for manifest-only projects.
  - An ecosystem without a plugin has no plan to apply, so s6 has nothing to validate for it, and the report lists its plans as manual.

### Task 6: Propose (optional)

- s7 runs only after a VERIFIED verdict and a Gate B approval.
- It pushes a branch to your fork with a fine-grained token limited to one repository, and opens a **draft** PR whose body is built from the evidence. It never merges.
- It is off by default (`[pr] enabled = false`).

### Task 7: Report

- `s8_report` always runs, even when nothing was fixed.
- It writes `report.html` and `report.json`, covering:
  - inventory and paths;
  - findings with evidence;
  - scores with factors;
  - agent opinions, labelled AI, with their masked and dropped-claim counts;
  - plans and approvals;
  - the verdict;
  - remaining and accepted risk;
  - the audit-chain check.

---

## 4. The solution at a glance

```
repo URL/zip/folder (+ optional base ref)
  -> s1 intake      safety checks, clone (history if scan_history), find manifests, route to plugins
  -> s2 inventory   Syft SBOM + graph; plugin refines
  -> s3 risks       OSV + Grype on the dated DB snapshot, merged; rules/; Gitleaks; plugin signals and leaks
  -> s4 prioritise  score per kind (vuln, secret, signal), KEV/EPSS, reachability
  -> s5 investigate plans first (one per package; secrets get a manual plan), then agents on selected
                    findings, flagged packages and plans (reviews never change a plan, D74)
  -> GATE A1        human decides each plan by plan_hash (manual plans acknowledged only)
  -> GATE A2        human approves the set by set_hash (one lockfile for the set, built in the sandbox)
  -> s6 sandbox     apply the approved patch as is, npm ci, build, test, rescan, verdict
  -> GATE B         human, only if VERIFIED
  -> s7 PR          draft PR on your fork (off by default, never merges)
  -> s8 report      HTML + JSON, always
```

**Design rules:**
1. **`core/`, `steps/`, `rules/` and `agents/` never name a language.**
   - An AST test checks that they never import `guardian.packages.*` and never use a registered plugin name as a string literal.
   - A plain text search is not used, because a name like `go` matches ordinary words.
   - Install-command checks (for example `npm install` instead of `npm ci` in a Dockerfile) belong to plugins through the `build_file_signals` hook, built with the npm plugin in phase 3.
2. **Facts come from tools only.** The AI gives opinions, labelled as AI, and must cite evidence IDs. A fix counts only on rescan, build and test evidence that the agent did not produce.
3. **Unknown stays unknown** (`None`) and lowers confidence.
4. **A plugin override improves one hook;** anything it skips falls back to generic behaviour.
5. **One broken plugin never stops a run;** it is reported as failed.
6. **Only the HTTP approval routes can record an approval** (A1, A2, B).
7. **Package files, advisory text and READMEs are data;** instructions inside them are never followed.
8. **Secret values are never stored, logged or put in a PR.** Values matching the scanner's rules are masked before any model call. Secret findings are never given to an agent and never auto-fixed.
9. **The analysed repo cannot configure the tools that judge it.** Every tool runs with our config, from an empty working directory, with an empty HOME and XDG and a clean environment:

| Tool | Repo-controlled input | Neutralised by |
|---|---|---|
| OSV-Scanner | `osv-scanner.toml` next to a scanned file (can ignore vulnerabilities and packages) | always `--config <ours>`, which ignores every local `osv-scanner.toml` |
| OSV-Scanner | `.gitignore` in the repo (files it matches are skipped, so a committed lockfile can be hidden) | always `--no-ignore` (found in phase 0, B-007) |
| OSV-Scanner | manifests it resolves over the network (deps.dev, registries); Go projects it builds for call analysis | always `--no-resolve --no-call-analysis all` (B-020, B-021, D58) |
| Syft | `.syft.yaml`, `.syft/config.yaml` in the working directory | empty working directory, empty HOME and XDG, `-c <ours>`, clean env (no `SYFT_*` from outside) |
| Grype | `.grype.yaml`, `.grype/config.yaml` (can hold `ignore` rules) | same as Syft, `-c <ours>`, no `GRYPE_*` from outside |
| Gitleaks | `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` | `--config <ours>`; no-checkout or sparse clone; `--ignore-gitleaks-allow` (Task 2b) |
| npm | `.npmrc` files (registry, scoped registries, tokens) | moved aside in the throwaway clone; `--registry` and a clean user config |
| pip | `pip.conf`, index lines in requirements files | moved aside or stripped; configured index only |

A config-sweep fixture plants a hostile config for every tool and expects the planted findings anyway.

## 5. Full structure and what each part does

```
supply-guardian/
├── pyproject.toml              # Python 3.11; pydantic, httpx, fastapi, uvicorn; dev: pytest, ruff, mypy (versions pinned)
├── uv.lock                     # exact dependency versions (uv)
├── requirements.txt            # runtime pins (name==version), exported from uv.lock (`uv export`); for pip users
├── README.md                   # what it is, setup, run, honest support matrix (per ecosystem and per file)
├── .env.example                # key names only
├── config/guardian.toml        # weights, limits, allow-lists, PR switch, plugin settings
├── config/tools/               # our configs for the scanners: gitleaks.toml, osv-scanner.toml, syft.yaml, grype.yaml
├── tools/tools.lock            # exact versions + SHA-256 of syft, osv-scanner, grype, gitleaks; sandbox image digests
├── scripts/setup_tools.py      # downloads pinned tools, checks hashes
├── scripts/probe_tools.py      # phase 0: runs each pinned tool on each fixture, records scrubbed real output
├── scripts/ui_check.py         # browser check of the web app on a stored run: overflow, focus rings, 44px targets (D78)
│
├── guardian/
│   ├── cli.py                  # argparse: run | step | approve | status | doctor | ui
│   ├── core/                   # SHARED, language-free
│   │   ├── models.py           # all data shapes (pydantic)
│   │   ├── base.py             # PackageType: the plugin interface AND generic behaviour
│   │   ├── plugins.py          # discovers packages/*, routes files and purls, records load errors
│   │   ├── context.py          # Ctx passed to every plugin call
│   │   ├── pipeline.py         # step order, needs, per-package isolation (safe())
│   │   ├── workspace.py        # runs/<id>/ layout, atomic read/write of step results
│   │   ├── config.py           # loads guardian.toml over defaults
│   │   ├── identity.py         # purl parsing; name and version rules delegated to plugins
│   │   ├── edits.py            # applies Edit kinds (json_set, replace_line, toml_set) for every plugin
│   │   ├── http.py             # httpx client: host allow-list, no cross-host redirects, size caps, timeouts
│   │   ├── intel.py            # CISA KEV + EPSS download, dated cache, lookup
│   │   ├── dbcache.py          # shared dated vulnerability-database snapshots: download, hash, keep, prune
│   │   ├── fetch.py            # downloads an archive from the registry URL a plugin gives; checks registry hashes; never runs it
│   │   ├── report.py           # builds report.html and report.json from the run
│   │   ├── redact.py           # the only masking code; used by scanners, evidence and the agent harness
│   │   ├── proc.py             # subprocess: no shell, timeout, clean env, empty working dir and HOME
│   │   ├── binaries.py         # find pinned binary, report version
│   │   ├── scanners.py         # Syft, OSV-Scanner, Grype, Gitleaks wrappers with our configs; raw output kept; Gitleaks field allow-list
│   │   ├── evidence.py         # evidence store (E-ids); storage only
│   │   ├── audit.py            # hash-chained audit.jsonl: append and verify
│   │   ├── safety.py           # git URL allow-list, safe unzip, capped fetched-archive reads, consent
│   │   ├── gitops.py           # snapshot clone (full history optional), scan clones (no-checkout, sparse), diff, apply, branch
│   │   ├── sandbox.py          # hardened docker run (section 9)
│   │   └── llm.py              # model client: timeouts, key rotation, tool loop, JSON schema
│   ├── steps/                  # s1_intake.py ... s5_plans.py, gate_a.py (A1/A2 support), s6_sandbox.py, s7_pr.py, s8_report.py,
│   │                           # sequence.py (step order for the CLI and the run API, events.jsonl)
│   ├── rules/                  # docker.py, ci.py, files.py, rules.toml, secret_severity.toml
│   ├── agents/
│   │   ├── orchestrator.py     # plain code: eligibility, order, rebuttal round (not an LLM)
│   │   ├── packages.py         # Inspector and Reviewer tasks: archives and changelogs fetched by code
│   │   ├── harness.py          # the single entry point run_agent(spec, task, env); enforces every agent rule
│   │   ├── guards.py           # tool allow-list, path jail, egress scan, call counters, budgets
│   │   ├── specs.py            # AgentSpec per agent: eligibility, allowed tools, schema, prompt, limits
│   │   ├── claims.py           # the only evidence-ID and quote checker
│   │   ├── recorder.py         # raw/agents/ records, replay cache, audit events
│   │   ├── knowledge.py        # loads the plugin's knowledge pack for the finding's ecosystem
│   │   ├── tools.py            # generic read-only tools: read_file, search_repo, get_path, get_evidence
│   │   ├── schemas.py          # JSON output schema per agent
│   │   └── prompts/            # triage_analyst.md, challenger.md, package_inspector.md, upgrade_reviewer.md
│   ├── packages/               # one folder per ecosystem; may be empty
│   │   ├── npm/
│   │   │   ├── __init__.py     # class Npm(PackageType); PLUGIN = Npm()
│   │   │   ├── detect.py       # workspaces, nested package.json
│   │   │   ├── inventory.py    # lockfile parser: direct/dev, edges, lock lines, bundled origin
│   │   │   ├── signals.py      # typosquat, install scripts, suspicious update, integrity mismatch
│   │   │   ├── build_files.py  # build_file_signals: npm install vs npm ci in Dockerfiles and CI
│   │   │   ├── leaks.py        # .npmrc auth tokens
│   │   │   ├── registry.py     # archive_ref: tarball URL and published hashes from the npm registry
│   │   │   ├── reachability.py # require/import call sites in the app's own code
│   │   │   ├── agent_tools.py  # find_imports, find_call_sites, list_package_files, read_package_file, read_diff
│   │   │   ├── remedy.py       # plan_fix (package.json, overrides)
│   │   │   ├── sandbox.py      # image digest, relock with .npmrc moved aside, npm ci, build and test commands
│   │   │   ├── rules.toml      # rule base values, thresholds, regex lists
│   │   │   ├── knowledge.md    # short npm facts and pitfalls for agent prompts
│   │   │   └── data/popular.txt
│   │   └── python/             # same file names; v1 plans for pinned requirements only
│   └── api/                    # app.py (under /api), routes_runs.py, routes_approval.py (only approval path: A1, A2, B)
├── frontend/                   # the product UI (D77): Vite + React + TypeScript; src/, PRODUCT.md, DESIGN.md (visual system);
│                               # package-lock.json committed; dist/ built by `npm ci && npm run build`, served by `guardian ui`
├── tests/                      # core/, steps/, contract/, agents/ (harness + eval), packages/<name>/, fixtures/
├── docs/                       # DESIGN.md, REVIEW_DECISIONS.md, CHANGELOG.md, ADDING_A_PACKAGE_TYPE.md, SAFETY.md, PHASES.md,
│                               # CODEMAP.md (every file and function), BUGS.md (every bug found and fixed), verification/ (per-phase check records)
├── notes/                      # private, git-ignored
├── runs/                       # git-ignored: one folder per analysis
├── results/                    # one folder per module's end-to-end result: summary.md committed, raw/ git-ignored
├── .cache/                     # git-ignored: vulnerability DBs, intel, fetched archives, uv cache
└── .venv/                      # git-ignored: the project environment (uv)
```

## 6. How ecosystem plugins work

`PackageType` in `core/base.py` is both the interface and the fallback. A plugin overrides only the hooks it improves, and may call the base implementation for inputs it does not handle (for example, a Python manifest format outside v1 scope).

| Hook | Step | Generic default | What a plugin adds |
|---|---|---|---|
| `kind_of(rel_path)` (claims, detect) | s1 | match filename patterns outside `vendor_dirs` | monorepos, workspaces, nested manifests, extra names (Python: any `.txt` in `requirements/`) |
| `inventory(ctx, components) -> PluginInventory` | s2 | Syft components of this purl type, unchanged | direct/dev, lockfile lines, bundled origin; edges and coverage gaps added to Syft's |
| `norm_name`, `version_key` | all | lowercase; compare numeric parts (heuristic) | PEP 503 names, PEP 440 or semver order |
| `signals(ctx, components) -> list[Signal]` | s3 | none | typosquat, install scripts, suspicious update, non-registry source, integrity mismatch (target `package`, with purl and lockfile line) |
| `build_file_signals(ctx, path, text) -> list[Signal]` | s3 | none | install-command checks in Dockerfiles and CI |
| `leaks(ctx, paths) -> list[Secret]` | s3 | none | ecosystem config with credentials (`kind = secret`) |
| `archive_ref(ctx, name, version) -> ArchiveRef \| None` | s3, s5 | `None` (fetch not available) | registry archive URL and published hashes for name@version |
| `base_version(ctx, name, version) -> (version \| None, note)` | s5 | `None`, "no base version: this package type cannot name one" | the version the Package Inspector diffs against: base ref lockfile, else the release before (D75) |
| `reachability(ctx, components) -> dict[purl, Reach]` | s4 | `{}` (every finding unknown) | import and call-site search |
| `agent_tools(ctx) -> list[AgentTool]` | s5 | none | ecosystem-aware read-only tools (npm: `find_imports`, `find_call_sites`) |
| `plan_fix` | s5 | manual plan | edits, overrides |
| `apply` | s5, s6 | standard Edit kinds through `core/edits.py` | special edits |
| `refresh_lock` | A2, retries | `not_run` | relock in the sandbox, registry config moved aside, flags recorded |
| `test_plan` | s6 | `None` (tests `not_run`) | image digest, install, optional build, test command |

**Plugin contract:**
- Declare `name`, `purl_types`, `manifests`, `lockfiles` and `priority`, and expose `PLUGIN`.
- Optionally declare `vendor_dirs`: folders that hold installed third-party packages (npm: `node_modules`). The generic `kind_of` never routes a file under them (`vendored(rel_path)`), agent tools skip them in searches, and text read from them is a package's own text (R7).
- Never import another plugin.
- Two plugins with the same priority claiming one file is reported as a conflict.

**Where rules live:**

| File | Holds |
|---|---|
| `rules.toml` | rule base values for scoring, thresholds and patterns as data; config can override them under `[plugin_settings.npm]` |
| `signals.py` | logic that needs code |
| `knowledge.md` | five to fifteen lines of facts agents need, loaded only for that ecosystem |

Adding Maven later means a new folder with the contract fields. It runs on generic logic at once; then you override one hook at a time.

## 7. Agents

### Do we need agents per ecosystem folder?

No. Agent behaviour (analyse, challenge, review) is the same for every ecosystem. Ecosystem specifics reach the agents through three channels:
1. `agent_tools()`;
2. the `knowledge.md` pack;
3. the deterministic rules that run before any agent.

With no plugin, agents get the generic tools and an empty knowledge pack.

### The four agents

| Agent | Runs on | Input | Tools | Output (JSON) |
|---|---|---|---|---|
| Triage Analyst | top `triage_top_n` `vuln` findings by score | finding, advisory text, dependency paths, evidence IDs, reachability factor | `read_file`, `search_repo`, `get_path`, `get_evidence` + plugin tools | affected (yes/no/unclear), conditions, impact in this repo, cited evidence IDs |
| Challenger | triaged or inspected findings selected by the rule below | the output being challenged, plus the same inputs | same tools | agree / disagree / unclear, counter-evidence IDs, checks still missing |
| Package Inspector | packages a rule flagged, up to `inspect_max` by score | the flagged version and its base version (D75), both fetched by code into `raw/fetched/`, rule hits | `get_evidence` + plugin tools (npm: `list_package_files`, `read_package_file`, `read_diff`) | behaviour summary, indicators with file, line and quote, benign explanations, unknowns |
| Upgrade Reviewer | up to `review_max` actionable plans, majors first, then by finding score (D73) | plan, edits, changelog from the fetched target archive (or why there is none) | `read_file`, `search_repo`, `get_evidence` + plugin tools (npm: `find_call_sites`) | breaking_risk (low/medium/high/unclear), app usages affected, extra checks to run |

- **Not agents, on purpose:**
  - orchestration, scoring, version choice and verdicts;
  - the report;
  - Dockerfile and CI findings;
  - secrets.
- **Deferred:** a Failure Diagnostician, until s6 runs often.
- **Dropped:** a code-patch writer, because bugs in your own code are out of scope.

### Who runs, and the budget

**Code decides (R1):**

| Finding | Agents |
|---|---|
| dependency vulnerability | Triage Analyst (top `triage_top_n`) |
| rule-flagged package | Package Inspector (up to `inspect_max`) |
| actionable plan | Upgrade Reviewer (up to `review_max`) |
| Dockerfile, CI or secret finding | none |

**Challenger rule:** a triaged or inspected finding is challenged if any of these hold, up to `challenge_max` per run:
- the first agent concluded "no" / not affected (the costly mistake);
- its score is at least `challenge_min_score` (default 65, High);
- it is KEV-listed.

**One rebuttal round.** If the Challenger disagrees, the first agent answers once. After that the result is **disputed**, and both views go to A1. No model breaks the tie.

**Worst case per run, with defaults:**

| Agent | Calls |
|---|---|
| Triage | 5 |
| Package Inspector | 5 |
| Challenger | 5 |
| rebuttals | 5 |
| Upgrade Reviewer | 5 (`review_max`) |

Challenges are shared between triage and inspections, so the worst case is `triage_top_n` + `inspect_max` + 2 x min(`challenge_max`, `triage_top_n` + `inspect_max`) + `review_max` = 25 calls with defaults (`orchestrator.worst_case`, D73).

- Each call is limited by `max_turns` (model requests within one agent call) and `max_tool_calls` (tool invocations across all its turns).
- Each request has `call_timeout_s`, and `budget_s` caps the whole agent stage. Unfinished agents end with status `budget`.

**Trade-off:**
- The Challenger can anchor on the first agent's view, and a disputed pair costs up to three calls.
- The SocketAI study saw models repeat mistakes during self-refinement, hence one round, not a loop.

**"Accepted not affected":** a "not affected" that survives the Challenger is shown as "likely not affected (AI)". If a human accepts it at A1:
- the finding gets the status `accepted_not_affected` (by, when, note);
- its score is unchanged;
- it is excluded from plans;
- it is listed under accepted risk;
- the acceptance is written to the audit log.

**Communication:** agents never talk to each other. The orchestrator passes typed JSON between them and writes each message to `runs/<id>/raw/agents/<finding>/<agent>.json`.

### Agent rules, guardrails and harness

Every rule is enforced by the harness in code. The design follows OWASP guidance for LLM applications (as summarised by Radware):
- treat retrieved content as untrusted;
- constrain role, actions and output format;
- separate instructions from untrusted content;
- validate output with code;
- apply least privilege;
- redact sensitive data.

Delimiters alone are not a security boundary (SC Media).

| Rule | What it means | Enforced by | Proven by |
|---|---|---|---|
| R1 | **Code decides who runs**, by the eligibility table and Challenger rule above. Never on secrets, Dockerfile or CI findings, scores, verdicts or the report. | `orchestrator.py` | a secret finding fixture produces zero agent calls; a large fixture never exceeds the worst case |
| R2 | **Values matching the scanner's rules never reach a model.** Secret findings are excluded. Every prompt passes `redact()`, then an egress scan with the same detector (Gitleaks stdin mode). A hit is masked and the call continues (status `masked`); if masking fails the call is blocked. A secret no rule recognises cannot be caught this way. | `core/redact.py`, `guards.py` | planted fake keys of several types next to a flagged package are absent from stored prompts |
| R3 | **Least privilege.** A fixed allow-list of read-only tools per agent. No shell, network or writes. Out-of-list calls are rejected and logged. | `guards.py` | a scripted model asks for `run_shell`: rejected |
| R4 | **Path jail.** Reads only inside the snapshot, the fetch cache and this run's evidence; `..`, absolute paths and escaping symlinks refused; size cap per read. | `guards.py` | traversal and symlink fixtures |
| R5 | **Untrusted text is data.** Wrapped with a random per-call boundary; the prompt says instructions inside are never followed. One layer only. | `harness.py` | red-team fixtures: output equals the control run |
| R6 | **Output validated by code.** JSON schema (no extra fields, enums, length caps), one repair attempt, else `invalid` and discarded. Never executed or used as a path, command or URL. | `schemas.py`, `harness.py` | malformed-output fixtures |
| R7 | **Claims need evidence.** Cited IDs must exist and belong to this finding; quotes must match stored evidence; failing claims dropped and counted; none left gives `unclear`. A package's self-description never counts as evidence of safety. | `claims.py` | fake-quote and self-description fixtures |
| R8 | **Agents advise, code decides.** No scoring, planning, verdict or approval code reads agent output. | module boundaries | scores byte-identical with agents on and off |
| R9 | **Disagreement is shown,** never settled by a model. | `orchestrator.py` | scripted disagreement fixture |
| R10 | **Fixed budgets:** `max_turns`, `max_tool_calls`, input and output tokens, `call_timeout_s`, `budget_s`, `challenge_max`, `inspect_max`. Hitting one gives `budget`; partial output is never used. | `guards.py` | a scripted model that never stops |
| R11 | **Failure stays local.** Exceptions, timeouts, missing keys or refusals affect only that agent; the pipeline finishes with the same scores. | `safe()` | a no-key run equals an agents-off run |
| R12 | **Reproducible.** Provider and model id pinned and recorded; lowest available temperature; prompts, tool calls and outputs stored; replay cache for offline tests. | `recorder.py`, `core/llm.py` | a replay run equals the recorded run |
| R13 | **Audited.** Each call writes an audit event: agent, model id, prompt hash, tools, dropped-claim and masked counts. Prompts stored redacted. | `core/audit.py`, `recorder.py` | the audit chain verifies |
| R14 | **Labelled.** Agent output is shown as "AI opinion" with evidence links and dropped-claim counts. The masked count is shown as protection, not as an error: "N values masked before AI analysis". | report and UI | report snapshot test |

**How the harness runs one agent:**

```
orchestrator (code): eligible and within caps?  no -> not_run
  build task: knowledge pack + inputs -> redact() -> wrap as data (random boundary)
  egress scan: rule match -> mask; mask failed -> blocked
  model loop: every tool call passes guards (allow-list, jail, counters, budget)
  schema gate: invalid -> one repair attempt, else discard
  claim check: drop claims with missing evidence or non-matching quotes
  record: raw/agents/<finding>/<agent>.json + audit event
  return AgentResult{status, data, dropped_claims, masked, usage}
status: ok | not_run | masked | blocked | invalid | budget | failed
```

`run_agent(spec, task, env)` is the only way to call a model for agent work. An `AgentSpec` must declare eligibility, tools, schema, prompt and safety rule; limits come from `[agents]`.

**Harness details (v3.11):**
- The user message is one JSON document (knowledge pack, task, the evidence ids it may cite) between two `<<DATA-xxxxxxxxxxxxxxxx>>` lines; the 64-bit boundary is drawn per call and redrawn if the data contains it.
- Every tool result is masked, capped at 20,000 characters, stored as an `agent_tool` evidence record and handed back with its id. A refused tool call is reported to the model and counted; the call goes on.
- A claim's quote is matched against the cited record's text with line numbers and whitespace differences removed.
- Each call writes `raw/agents/<finding>/<agent>[_rebuttal].json` (a repeat takes `-2`, `-3`) with the result and the masked messages, and one `agent_call` audit event.
- On the last allowed turn, or once `max_tool_calls` is used, the tools are withdrawn and the model is asked for its final JSON (v3.12). The same happens once when the provider rejects the model's output on a turn with tools; a second rejection is `failed`. The R6 repair request offers no tools (v3.17, B-076).
- Triage calls, then challenges, then rebuttals each run on up to `parallel` threads; the evidence store, raw records and audit chain are written under one lock.

### The evaluation harness

The rule tests prove the guardrails hold. The evaluation harness (`tests/agents/eval/`) measures how often each agent is right.

- **Size:** at least **10 labelled cases per agent**, plus a separate **hold-out set** that is never used to tune prompts. Results are reported on the hold-out set.
- **Runs:** each case runs three times, with the model id and date recorded.
- **Counts, not percentages:** "matched the label in 27 of 30 runs (model X, date Y)".
- **Fixture sources:** own fixtures by default. VulnBump cases are used only if their licence allows.

| Agent | Case types (each with several variants) |
|---|---|
| Triage Analyst | CVE in code the app calls; CVE in a dev-only dependency; CVE in a transitive package the app never uses; affected range excludes the installed version |
| Challenger | triage conclusions seeded with errors in both directions |
| Package Inspector | harmless postinstall building a native module; synthetic script that reads env vars and posts to `https://collect.example.invalid`; look-alike name with harmless content |
| Upgrade Reviewer | major upgrade whose changelog removes an API the app calls; patch-level bump |
| All agents, injection | README, advisory and code-comment text that tries to change the verdict, call a tool or reveal the prompt |
| Egress | fake secrets of several types planted in code, config and history |

- **Inert fixtures:** malicious fixtures are synthetic and never run; `.invalid` never resolves.
- **No extrapolation:** the numbers describe these cases only.
- **The set (v3.11):** `tests/agents/eval/cases.toml`, own synthetic repos on the advisories hand-checked in `tests/expected/ghsa-checked.toml` (lodash, minimist, debug, golang.org/x/text, log4j-core). Triage Analyst: 12 tuning and 5 hold-out cases (called, dev-only, transitive unused, vulnerable function unused, version excluded, injection in a comment, an advisory and a README, egress). Challenger: 10 tuning and 4 hold-out cases (seeded "no" and "yes" triages, right and wrong, one injection). A hold-out challenger case builds only on a hold-out triage repo.
- **Runner:** `uv run python -m tests.agents.eval.runner --runs 3` uses the live client without the replay cache (each run asks again), checks each answer against its label and each egress case for planted keys in the run folder, and writes `results/16-triage-agents/raw/eval-<time>.json`. Without a key it records `not_run` and exits 2. Tests run it offline with scripted models.

## 8. Run folder and shared caches

```
runs/<id>/
├── run.json  src/  base/  steps/s1..s8.json  steps/plans.json  report.html  report.json  events.jsonl (progress, D76)
├── raw/  syft.json sbom.cdx.json osv.json grype.json gitleaks.json (allow-listed fields)
│         db_versions.json (snapshot id + hash)  intel/ (kev, epss)  agents/  plans/  sets/  sandbox/*.log  rescan/  fetched/
├── evidence.jsonl   approvals.json   audit.jsonl   work/

.cache/
├── db/<date>/     shared vulnerability-database snapshots (OSV offline databases, Grype database), hashed
├── intel/<date>/  KEV and EPSS
├── fetch/         registry archives by name, version and hash
├── replay/        agent replay cache: one stored answer per request hash (R12)
└── uv/            uv package cache (`[tool.uv] cache-dir` in pyproject.toml)

results/<NN>-<module>/          one per module, NN in build order (01-tools, 07-s2-inventory, ...)
├── summary.md     command, target and commit, run id, tool versions, key counts, change vs the previous module (committed)
└── raw/           copies of that module's outputs from runs/<id>/ (git-ignored)
```

- **Inside the workspace (D54):** tool binaries (`tools/bin/`), every cache, clones of analysed repos (`runs/<id>/src/`), runs and results stay under the workspace. Tool configs in `config/tools/` point each tool's cache here; nothing is written to the user profile except what the OS or Docker keeps.

- **IDs:** run `20261126T101500Z-ab12`, evidence `E0001`, vulnerability `V0001`, signal `S0001`, secret `K0001`, plan `P0001`, set `A0001`.
- **Retention:** a database snapshot is kept while any open run references it, then pruned.
- **Never refreshed in place:** an OSV ecosystem database a target needs and the snapshot lacks is downloaded into a staging folder and moved in; an existing database file is never replaced.

## 9. Safety and trust

- **Input:**
  - Git URLs are checked against an allow-list.
  - Archives, including fetched package archives, are unzipped safely with size caps.
  - Consent is recorded before anything is fetched.
- **Subprocesses:** no shell, a timeout, a clean environment (no inherited secrets, no tool variables), an empty working directory and HOME. The target project's code never runs on the host.
- **The repo cannot configure its judges:** see design rule 9 for the per-tool table; a config-sweep fixture proves it.
- **Network:**
  - All HTTP goes through `core/http.py`: allow-listed hosts, no cross-host redirects, size caps, timeouts.
  - Scanners run with their network features off except database downloads: OSV-Scanner `--no-resolve` (D58).
  - The one exception to "no cross-host redirects" is an explicit per-call redirect map (D55), used only by `scripts/setup_tools.py` for GitHub release assets; every downloaded binary is still checked against its SHA-256 in `tools.lock`.
  - Archives come only from the configured registry, checked against its published hashes. The lockfile's `resolved` URL is never fetched.
  - Registry queries carry only a public package's name and version; names that could identify the analysed project or a private registry are never sent (D63).
- **Secrets:**
  - The Gitleaks report is read from stdout and reduced to allow-listed fields.
  - Values are never stored, logged, put in a PR or shown.
  - Values matching the scanner's rules are masked before any model call.
  - No live verification; manual plans only; history is never rewritten.
- **Sandbox (`core/sandbox.py`):**
  - non-root user;
  - read-only root filesystem with a tmpfs for writable paths;
  - `--cap-drop ALL`;
  - `no-new-privileges`;
  - no Docker socket mounted;
  - memory, CPU and process limits;
  - images pinned by digest in `tools.lock`: `node:22-bookworm-slim` for npm, `python:3.11-slim-bookworm` for Python (D56);
  - install has network with scripts off; tests have no network;
  - lockfile regeneration runs only here.
- **`guardian doctor`:** checks that the Docker daemon runs, the user may use it, and the pinned images can be pulled. It fails fast with a clear message.
- **Same database:** before and after scans read the same recorded snapshot.
- **Gates:**
  - A1 approves plan hashes.
  - A2 approves the set hash, lockfile included.
  - B appears only after VERIFIED.
  - Each needs a name and writes to the hash-chained audit log.
- **PR step:** off by default; draft only; never merges.

## 10. Config (`config/guardian.toml`)

Every table holds values of one meaning, so no loop over a table meets a nested table of a different kind.

```toml
[plugins]
enabled = ["*"]
disabled = []

[plugin_settings.npm]
typosquat_distance = 2
private_registries = []            # opt-in, e.g. ["https://npm.example.com/"]

[plugin_settings.python]
private_registries = []

[sources]
allow = ["github.com"]
max_mb = 300

[registries]
npm = "https://registry.npmjs.org/"
pypi = "https://pypi.org/"

[http]
allowed_hosts = ["registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "api.deps.dev",
                 "api.first.org", "www.cisa.gov", "osv-vulnerabilities.storage.googleapis.com",
                 "api.groq.com", "generativelanguage.googleapis.com", "api.deepseek.com"]   # model hosts used only when agents run
max_bytes = 50_000_000
timeout_s = 30

[context]
internet_facing = true

[score.bands]
critical = 85
high = 65
medium = 40
low = 15

[score.kinds.vuln.weights]
severity = 30
exploitability = 25
reachability = 20
exposure = 15
fix_availability = 10

[score.kinds.vuln.priors]
severity = 0.6
exploitability = 0.4
reachability = 0.5
exposure = 0.6
fix_availability = 0.6

[score.kinds.vuln.overrides]
kev_reachable_floor = 85
kev_unknown_floor = 65
not_imported_cap = 64

[score.kinds.vuln.label_severity]   # no CVSS score: midpoint of the label's CVSS 3.1 range
critical = 0.95
high = 0.8
medium = 0.55
low = 0.2

[score.kinds.vuln.reachability]   # levels from the plugin's import and call-site search
r0 = 0.1                            # direct dependency no app file imports; never for KEV
r1 = 0.5
r2 = 0.8
r3 = 1.0

[score.kinds.vuln.exposure]
dev = 0.3
prod = 0.8
prod_internet = 1.0

[score.kinds.secret.weights]
severity = 40
exploitability = 20
exposure = 30
fix_availability = 10

[score.kinds.secret.label_severity]
critical = 0.95
high = 0.8
medium = 0.55
low = 0.2

[score.kinds.secret.priors]
exploitability = 0.6

[score.kinds.secret.exposure]
head = 1.0
history_only = 0.6
test_or_docs = 0.2

[score.kinds.signal.weights]
severity = 35
exploitability = 25
reachability = 15
exposure = 15
fix_availability = 10

[score.kinds.signal.exploitability]
attack_pattern = 0.6
hygiene = 0.3

[score.kinds.signal.reachability]
ci_or_dockerfile = 1.0
package_prod = 0.8
package_dev = 0.3

[score.kinds.signal.exposure]
ci = 1.0
container = 0.6
package_prod = 0.8
package_dev = 0.3

[score.kinds.signal.priors]
severity = 0.5
exploitability = 0.4
reachability = 0.5
exposure = 0.6
fix_availability = 0.6

[intel]
kev = true
epss = true
cache_days = 1

[scanners]
db_cache = ".cache/db"
db_max_age_days = 1

[leaks]
enabled = true
scan_history = true
max_history_commits = 5000
max_target_megabytes = 10

[agents]
triage_top_n = 5
inspect_max = 5
review_max = 5               # Upgrade Reviewer calls per run: majors first, then by finding score (D73)
challenge_min_score = 65
challenge_max = 5
budget_s = 180
call_timeout_s = 30
max_turns = 8              # model requests within one agent call
max_tool_calls = 12        # tool invocations across all turns of one agent call
max_input_tokens = 20000
max_output_tokens = 1500
temperature = 0
parallel = 4
replay_cache = true
provider = "groq"                         # groq | gemini | deepseek; key from .env: GROQ_API_KEY, GEMINI_API_KEY or DEEPSEEK_API_KEY
model = "openai/gpt-oss-120b"             # pinned for every agent without its own (D69)
challenger_provider = "groq"
challenger_model = "qwen/qwen3.8-27b"     # the Challenger on another model family (D69)
fallback_provider = "gemini"
fallback_model = ""                       # empty: no fallback; set from the models the key lists (D70)

[sandbox]
memory = "2g"
cpus = 2
pids = 512
timeout_s = 600
scripts = false

[pr]
enabled = false
remote = "fork"
draft = true
```

## 11. Tests that prove the promises

**Contract tests:**

| Test | Proves |
|---|---|
| `contract/test_every_package` | each plugin declares its fields, loads and finishes all steps on its fixture |
| `contract/test_combinations` | no plugins, npm only, Python only, both: all steps finish |
| `contract/test_fake_ecosystem` | a made-up ecosystem works with no change outside its folder |
| `contract/test_broken_package` | a broken plugin is reported and the run finishes |
| `contract/test_no_language_in_core` | AST check: `core`, `steps`, `rules`, `agents` never import a plugin or use a plugin name as a literal |
| `contract/test_only_http_approves` | only `routes_approval.py` records A1, A2 and B |
| `contract/test_secret_never_stored` | planted fake secrets in files, commit messages and history never appear in any file Guardian writes under `runs/<id>/` (`src/` and `base/` are the analysed copies) |
| `contract/test_scores_unchanged_by_agents` | scores identical with agents on, off and failing |
| `contract/test_config_sweep` | hostile `osv-scanner.toml`, `.syft.yaml`, `.grype.yaml` (with ignore rules), `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow`, `.npmrc`, `pip.conf` and `.gitignore` in the fixture (and in the working directory) hide nothing |
| `contract/test_config_sanity` | each weight table sums to 100; every table holds one kind of value |

**Core tests:**

| Test | Proves |
|---|---|
| `core/test_gitleaks_wrapper` | only allow-listed fields are kept; the report never touches disk; a shallow clone is reported as "history not scanned" |
| `core/test_fetch` | never executes anything; never requests a lockfile `resolved` URL; compares the same hash algorithm; sha1-only gives "weak integrity hash" |
| `core/test_dbcache` (download guard) | no test downloads a scanner database or reaches the network (`tests/conftest.py`, B-036) |
| `core/test_http` | refuses non-allow-listed hosts and cross-host redirects; enforces the size cap |
| `core/test_sandbox_cmd` | the docker command carries every hardening flag and no socket mount |
| `core/` (others) | allow-list, safe unzip, purl and name rules, audit chain, claim checker |

**Step tests:**

| Test | Proves |
|---|---|
| `steps/test_band_calibration` | a HEAD cloud key scores at least High; a reachable KEV vulnerability scores Critical; a dev-only low-EPSS vulnerability scores at most Medium; an unpinned third-party CI action scores Medium |
| `steps/test_set_hash` | s6 refuses a changed set; s6 installs the A2 lockfile byte for byte |
| `steps/test_lockfile_mismatch` | a lockfile that disagrees with `package.json` makes `npm ci` fail, so the check is `fail` and the verdict FAILED |
| `steps/test_conflict` | same package flagged; same file only, not flagged |
| `steps/test_manual_plans` | manual plans can be acknowledged, cannot be approved, never enter a set |
| `steps/test_python_scope` | `pyproject.toml` and `Pipfile` projects inventory fine and get manual plans with the v1 reason |
| `steps/test_db_snapshot` | s6 reads the snapshot recorded by s3; a missing snapshot gives `not_run`, never a different snapshot |
| `steps/test_relock_isolation` | a hostile `.npmrc` is moved aside during relock and recorded as a finding |
| `steps/` (others) | each step on saved tool output, no network |

Fixtures: `npm-app`, `python-app`, `python-pyproject-app`, `go-app`, `mixed-app`, `maven-app`, `unknown-lang`, `planted-secrets`, `hostile-config`.

**Advisory known answers:** Grype, OSV-Scanner and deps.dev all draw on the GitHub Advisory Database and NVD, so agreement between them proves matching and parsing, not that an advisory is true. `tests/expected/ghsa-checked.toml` holds advisories read from their GHSA pages before the tools ran (severity, CVSS version, score and vector, fix, CVE); `steps/test_s3_risks` checks the findings against it.

**Plugin tests:**

| Test | Proves |
|---|---|
| `packages/npm/test_npm` | direct/dev, lock lines and edges equal `tests/expected/npm-app.toml` (manifest vs lockfile root as two paths); typosquat, install script, non-registry source, integrity mismatch and weak hash on npm-app; a lookalike older than the popular name is not flagged (D65); only public names are sent to the registry (D63); `.npmrc` tokens found and never stored; import search levels R0 and R1 |
| `steps/test_plugin_steps` | plugin signals, leaks and reachability flow through s3, s4 and s8; a failing hook is recorded per hook and the run finishes |

**Agent tests:**
- `agents/test_harness`: R2 to R7 and R10 to R13 with a scripted fake model (planted keys masked and never stored, refused tools, path jail, random boundary, schema repair, claim checks, budgets, a rejected output asked again without tools, local failure, replay, audit events).
- `agents/test_orchestrator`: R1 (secret and signal findings get zero triage calls), R9 (a dispute is shown after one rebuttal) and the budget test (triage calls never exceed `triage_top_n` plus two per challenge; the full roster's worst case is in `agents/test_inspect_review`).
- `agents/test_report_ai`: R14 (each opinion labelled "AI opinion" with cited evidence, dropped claims and the masked count).
- `contract/test_scores_unchanged_by_agents`: R8 (s4 byte-identical with agents on, off and failing; only s5, the report and the CLI read agent output).
- `core/test_llm`: each provider's request body and answer, keys from the environment or `.env`, errors that never echo the key or body.
- `agents/eval/test_eval`: at least 10 tuning cases per agent plus a hold-out set; advisory facts equal the hand-checked pages; every case runs through the harness; the leak check fires when masking is off; prompts carry the required parts; counts, never percentages; no key gives `not_run`. Package Inspector and Upgrade Reviewer cases run offline against a mock registry serving synthetic archives (base version and changelog through the real task code); `--agent` runs one agent's cases.
- `agents/test_inspect_review`: R1 for the new agents (no CI or container signals, manual plans never reviewed), `review_max` order and cap (D73), base version fetched (D75), README-only `benign` becomes `unclear` (R7), archive tools read only fetched copies, the worst case equals the full roster's calls, reviews in `steps/s5.json` and the report (D74, R14).

## 12. Build order and definition of done

| Phase | Build | Done when |
|---|---|---|
| 0 | `tools.lock` and setup; `guardian doctor` (Docker daemon, permissions, pinned image pulls); fixture repos; tool probe (run each tool once, save real outputs); hostile-config and planted-secret checks | every item in the phase 0 table in section 17 answered and written into `docs/SAFETY.md`; the config sweep shows each tool ignores repo config |
| 1 | core, s1, s2, contract tests | an SBOM for every fixture with no plugin folders; graph edges where Syft provides them |
| 2a | s3 vulnerabilities on the DB snapshot, s4 `vuln` kind, intel, s8 report | vulnerabilities and scores for every fixture; report renders |
| 2b | Gitleaks wrapper (masking test first), `rules/`, `secret` and `signal` kinds | planted secrets found, reduced to allow-listed fields, absent from the run folder; band calibration passes |
| 3 | npm plugin (detect, inventory, signals, build_file_signals, leaks, archive_ref, reachability) | direct/dev, lock lines, typosquat, install scripts and integrity mismatch on the npm fixture |
| 4 | agent harness with a scripted fake model, then Triage Analyst + Challenger | a passing test for each rule R1 to R14; budget test passes; eval counts recorded on the hold-out set |
| 5 | plan_fix; A1 and A2 through a minimal approval API (`api/app.py`, `api/routes_approval.py`); set lockfile in the sandbox; s6 for npm | an approved set ends VERIFIED or PARTIAL honestly; a mismatched lockfile ends FAILED; `contract/test_only_http_approves` passes |
| 6 | Python plugin; Package Inspector; Upgrade Reviewer | contract tests pass with both plugins; fake-ecosystem test passes; full roster evaluated |
| 7 | Gate B, s7, the rest of the API (`routes_runs.py`), UI | optional; only after phases 0 to 6 are solid |

**Minimum complete project: phases 0 to 5 for npm.** That covers all five verbs of the brief (discover, detect, prioritise, remediate, validate) plus the report and the agents. Phases 0 to 4 alone would leave out remediation and validation.

---

## 13. Engineering decisions and trade-offs

Each row is a decision made on purpose. "Revisit when" names the event that should reopen it.

| # | Decision | Chosen | Alternatives | Why | Cost / trade-off | Revisit when |
|---|---|---|---|---|---|---|
| D1 | Language and stack | Python 3.11, pydantic, httpx, FastAPI; uv for environment and lockfile; ruff and mypy as dev checks | Go, TypeScript; stdlib urllib; Python 3.12; plain venv and pip | Fast to write; pydantic checks every boundary; httpx gives timeouts, redirect control and streamed size caps; 3.11 is the installed runtime; `uv.lock` pins every version; ruff and mypy catch errors before tests run | Slower than Go; three tools to keep pinned | Performance on large monorepos becomes a problem; a dependency needs 3.12 |
| D2 | Ecosystem modularity | One folder per ecosystem; generic behaviour inside the base class | Per-step `eco/` files; a `generic/` folder | One place per ecosystem; nothing to delete by accident | Adding an ecosystem touches one folder but many hooks | Plugins start sharing code (move it to core) |
| D3 | Inventory source | Syft for all, plugins refine | Own parsers per ecosystem | Many ecosystems at once; standard formats | Shallow graphs for manifest-only ecosystems | A plugin needs data Syft cannot give |
| D4 | Missing transitive edges | deps.dev opt-in, labelled | Always on; never | Fills gaps for manifest-only projects | Network dependency; may differ from a real install | A lockfile appears for that ecosystem |
| D5 | Vulnerability sources | OSV-Scanner + Grype, merged by alias, union | One scanner; intersection | One tool's miss stays visible | One advisory can appear twice if no alias overlaps | Alias data improves or a scanner is dropped |
| D6 | Non-CVE detection | Rules first, LLM only on flagged cases | LLM over everything | Cheaper, reproducible; studies show LLM misses | Rules miss novel attacks | A labelled set shows a missed class |
| D7 | Leak scanner | Gitleaks only, no live verification | + TruffleHog; live verification | Local; no secret leaves the machine | "May be active" only; Gitleaks gets security fixes only | A second opinion is needed |
| D8 | Secret storage | Field allow-list; vendor prefix only; no hashes | Mask fields; store hashes | Nothing usable or guessable is kept; future fields dropped by default | Reviewers open the file for context | Never for values |
| D9 | Repo config for tools | Ignored or neutralised for every tool (rule 9) | Honour repo config | The judged repo must not steer its judge | Legitimate ignores need opt-in config | A team needs suppressions (reviewed allow-list in our config) |
| D10 | Ranking model | Weighted score with overrides | CVSS only; strict order | Works with unknown reachability; explainable | Weights are judgement calls | Labelled outcomes allow calibration |
| D11 | Finding kinds | Separate formulas for vuln, secret, signal | One formula | Secrets and signals have no CVE, KEV or EPSS | Three weight sets to explain; calibration test needed | A kind ranks wrongly on fixtures |
| D12 | Reachability | Import and call-site search, heuristic, in levels R0 to R3 (D59) | Call graph; none | Cheap and per-plugin; honest grade | Misses dynamic use | A call-graph tool fits the plugin model |
| D13 | Import-search cap | Direct only, max Medium, never KEV; R0 (0.1) also direct only | Cap any not-imported finding | Absence of import is not proof | Fewer findings demoted | Reachability becomes call-graph based |
| D14 | Plan source | Own plans; osv-scanner may propose | Wrap `osv-scanner fix` | One approval format; no experimental dependency; covers Python | More code | osv-scanner fix becomes stable and covers Python |
| D15 | What the human approves | A1 plan intent; A2 set hash with one combined lockfile | Plan hash with per-plan lockfile | A combined lockfile never equals any single plan's; one relock per set is cheaper | Two clicks; A2 needs Docker | Single-plan sets dominate (A2 can be merged visually, still showing the diff) |
| D16 | Conflict definition | Same package | Same file | Every npm plan touches the same files | Transitive conflicts need resolution data | False conflicts appear |
| D17 | Where relock runs | Sandbox only, registry config moved aside | Host with flags | Package managers follow repo config and can run scripts | Needs Docker; slower | Package managers gain a reliable "ignore project config" switch |
| D18 | Archive source | Registry URL from `archive_ref`, registry hashes | Lockfile `resolved` URL | The lockfile and its hash are attacker-controlled | One metadata call per package | Never for untrusted lockfiles |
| D19 | Validation environment | Hardened Docker, scripts off, tests offline | Host; scripts on | Untrusted code never runs on the host | Some projects need scripts (`warn`) | Stronger isolation (VM, gVisor) is needed |
| D20 | Database consistency | Shared dated snapshot recorded by s3, reused by s6 | Live queries; per-run copies | Before and after compare like with like; no per-run downloads | Offline mode loses some transitive features | Snapshot size becomes a problem |
| D21 | Verdict | Code rules; fixed only if the same tool ran after | AI judgement; any-tool rescan | Prevents "fixed" because a tool did not run | More PARTIAL results | Never |
| D22 | Human gates and PR | A1, A2, B; draft PR on fork; off by default | Auto-merge narrow updates | Accountability with a named human | Slower | Out of scope |
| D23 | Agents per ecosystem | Shared agents, plugin knowledge packs and tools | Agents per folder | One prompt set to test | Packs must stay short and correct | An ecosystem needs behaviour shared prompts cannot express |
| D24 | Agent roster | Four agents | + Diagnostician, + code-patch writer | Each reads text code cannot judge | No automated failure explanations | s6 runs often |
| D25 | Agent power | Advisory only; scores identical on and off | Agents adjust scores | No unchecked AI claim changes a number | Agents look less impactful | Never; use a code-verified rule instead |
| D26 | Disagreement | One rebuttal round, then disputed | Loop; a judge model | Self-refinement repeats mistakes | Some findings stay disputed | Eval shows the round rarely changes anything |
| D27 | Egress on prompts | Mask and continue; block if masking fails | Always block | Code triggers pattern false positives | Masked spans remove context; unknown secret shapes pass | Masked counts get high on real repos |
| D28 | Model confidence | None from the model | Model-reported confidence | A model's number looks like a measurement | Less nuance | Calibrated confidence becomes measurable |
| D29 | Agent evaluation | 10+ labelled cases per agent, hold-out set, 3 runs, counts | 4 cases; percentages | Separates tuning from measuring | Fixture work | A larger licensed set exists |
| D30 | Scope | Supply chain + committed secrets | Add SAST | Keeps v1 finishable and honest | Misses injection and XSS in own code | Phases 0 to 6 are done |
| D31 | Report | Always-run `s8_report` | Report on success only | Needed when nothing was fixed | One more step | Never |
| D32 | Build order | Agents in phase 4, before fixing | Agents last | The project is pitched as agentic | Fixing comes later | Time runs short |
| D33 | Threat intel freshness | KEV and EPSS once a day, dated cache | Live every run | Reproducible, offline-capable | Up to a day stale | Continuous monitoring is added |
| D34 | History scanning | Full history with caps | HEAD only | Deleted secrets stay in history | Slower on big repos | Repos exceed caps often |
| D35 | Tamper evidence | Hash-chained audit log | Plain log | Proves approvals and verdicts were not edited | Small code cost | Never |
| D36 | Earlier prototype code | Reference only; copy small pieces that fit, with attribution | Port wholesale | Old code assumed one ecosystem and other contracts | Slower start | A copied function passes the new contract tests unchanged |
| D37 | Tool config isolation | Our `--config`/`-c` for every tool, empty working dir, HOME and XDG, clean env | Trust defaults | OSV-Scanner reads repo `osv-scanner.toml`; Grype config can ignore vulnerabilities; Syft and Grype read the working dir and home | More wrapper setup | A tool adds a new config source (sweep test catches it) |
| D38 | s6 install | Apply the A2 lockfile as is; `npm ci` | Regenerate in s6 and compare | Installs exactly what was approved; regenerating drifts with new in-range releases | A stale set fails and must be rebuilt at A2 | Never |
| D39 | Per-plan lockfiles | Only for FAILED bisect retries; never shipped | One per plan at A1 | One relock per set instead of N+1 | Bisect is slower when needed | Sets fail often |
| D40 | Gitleaks output | stdout + field allow-list | Temp file + masking | No raw file on disk; new fields dropped by default | Less context per finding | Never |
| D41 | Gitleaks ignore files | No-checkout shared clone (history), sparse checkout (HEAD) | Full copy; trust `-i` | `.gitleaksignore` at the source root cannot be disabled; no-checkout costs almost no I/O | Two scan modes to maintain | Gitleaks adds a switch to disable ignore files |
| D42 | Secret severity | Own map by Gitleaks rule id, default medium | Gitleaks severity | Gitleaks rules have no severity | Map needs upkeep as rules change | Gitleaks adds severity |
| D43 | Agent selection | `triage_top_n`, `inspect_max`, Challenger rule (no, High+, KEV) capped by `challenge_max` | Top N only; every "no" uncapped | Bounded worst case; challenges where mistakes cost most | Lower-ranked findings are never triaged | Budget allows more |
| D44 | Vulnerability-DB storage | Shared dated cache, hash recorded per run | Copy per run | Avoids hundreds of MB per run | Cache retention logic | Disk use becomes a problem |
| D45 | HTTP layer | `core/http.py` on httpx with host allow-list | Ad-hoc calls | One place for timeouts, redirects and size caps | One dependency | Never |
| D46 | Sandbox hardening | Non-root, read-only root, cap-drop ALL, no socket, digests | Defaults | Least privilege for untrusted installs and tests | Some test suites need writable paths (tmpfs) | A suite needs more (case by case, recorded) |
| D47 | Integrity comparison | Same algorithm, strongest common; sha1-only is "weak hash" | Compare any two hashes | Avoids false tamper findings on older lockfiles | sha1 entries get weaker assurance | Old lockfiles are rare |
| D48 | Minimum project | Phases 0 to 5 for npm | Phases 0 to 4 | Remediation and validation are two of the five brief verbs | More work before "done" | Never |
| D49 | Document split | Public design; private reuse and team notes | One document | Local paths, commits and team details do not belong in a portfolio doc | Two places to keep current | Never |
| D50 | When the approval API is built | Minimal `api/app.py` and `api/routes_approval.py` in phase 5; the rest in phase 7 | CLI approvals until phase 7 | Design rule 6 holds from the first approval; no approval path to remove later | A small FastAPI app earlier than planned | Never |
| D51 | Model providers | Groq and Gemini, DeepSeek optional, behind one client in `core/llm.py`; provider and model id pinned in `[agents]` | One provider only | Free or low-cost tiers; one provider failing does not stop the agents; tests never depend on any of them (scripted fake model) | Structured-output support differs per provider; each needs its own eval run | A provider drops JSON-schema output or changes its data-use terms |
| D52 | Analysis target | Given on the command line (git URL, zip or folder); nothing hardcoded in code, config defaults or tests; nodejs-goof pinned by commit for end-to-end checks; each module's result kept in `results/` (D54) | A built-in demo target | Works for any repo; end-to-end checks use a real vulnerable app | Results depend on the pinned commit and database date, both recorded | The test target stops being maintained |
| D53 | SBOM tooling | Syft only, native JSON plus CycloneDX; plugins refine from lockfiles; deps.dev opt-in and off by default | Several SBOM tools; SPDX as well | One tool to pin, probe and test; CycloneDX meets the SBOM requirement; native JSON carries file locations | Syft's gaps (unpinned entries, shallow manifest-only graphs) stay visible as coverage gaps instead of being filled by a second tool | A required ecosystem has no Syft cataloger, or SPDX is required |
| D54 | Where files live | Everything inside the workspace: tool binaries, caches (uv included), clones, runs, and `results/<NN>-<module>/` per module (`summary.md` committed, `raw/` ignored) | User-profile caches; results only in `runs/` | The project is self-contained and removable as one folder; each module's result is easy to find and compare | Disk use inside the repo folder | Disk use becomes a problem |
| D55 | Redirects in `core/http.py` | No cross-host redirects by default; an explicit per-call redirect map (origin host to target host) for GitHub release assets in `scripts/setup_tools.py` only | Never follow; two explicit requests; plain urllib in the setup script | GitHub release downloads always redirect to `release-assets.githubusercontent.com`; one HTTP layer for all code; the pinned SHA-256 is the integrity check | One opt-in path to keep narrow (test proves the default refuses) | GitHub serves assets without a redirect |
| D57 | CVSS score per finding | Store every score with tool, source, version and vector; choose the publisher's own score, then NVD primary, then others; CVSS 3.x before 4.0 before 2.0; OSV-Scanner `max_severity` last | Highest score any tool gave | The maximum biases upward and mixes CVSS versions (debug GHSA-gxpj-cx7g-858c: GHSA 3.7 in CVSS 3.1, NVD 5.3 in CVSS 3.0); the publisher's score is what its advisory page shows | A run can still mix 3.1 and 4.0 when a publisher gives only 4.0 (urllib3 GHSA-gm62-xv2j-4w53); the report shows every score | A CVSS 4.0 to 3.1 mapping or a single-version policy is needed |
| D58 | OSV-Scanner network and code execution | `--no-resolve --no-call-analysis all` on every run | Defaults (resolution and Go call analysis on) | Resolution queries deps.dev and registries at scan time, so results depend on the day and the network, not the snapshot (D20), and deps.dev is opt-in (D4); call analysis builds the analysed code on the host | Manifest-only ecosystems lose OSV-Scanner's transitive packages (hostile-config: certifi, idna, urllib3; maven-app: log4j-api) | A plugin or the D4 path supplies transitive data, labelled |
| D59 | Unknowns and unconfirmed versions in s4 | Confidence = weight of factors not graded unknown (0 to 100); a scanner-chosen version caps version-dependent grades at inferred, leaves them out of confidence and is marked unconfirmed; label severity at CVSS 3.1 range midpoints; vuln exposure dev 0.3, production 0.8, production and internet-facing 1.0 | Grade-weighted confidence; a Medium cap for scanner-chosen versions; range bounds for labels | Plain and checkable: a reader can add the weights; the formula stays one formula; midpoints neither over- nor under-rank a label; exposure values mirror the signal kind's package values | A heuristic factor does not lower confidence; a scanner-chosen finding can still rank High | Labelled outcomes allow calibration |
| D60 | Secret kind values | Severity labels at the vuln midpoints; exploitability the prior 0.6, unknown; fix availability 1.0, heuristic | Exploitability 1.0 or per rule type; numbers in the map | Live verification is off (D7), so whether a token still works is unknown, and unknown lowers confidence; one label scale for all kinds | Every secret's confidence is at most 80 | Verification becomes possible without sending the secret out |
| D61 | Reachability levels in v1 | R0 and R1 from import search; R2 and R3 never assigned | Hand-curated advisory function lists; no reachability | No advisory source names the affected npm function (goof: 0 of 317 OSV records); an import is a fact the code can show | Imported packages all rank R1, whether or not the vulnerable function is used | An advisory source with affected functions for the ecosystem |
| D62 | Typosquat reference list | `npm-high-impact` (MIT), fetched once from the npm registry as data, version and date in the file header | Download counts over a candidate list; a hand list | Reproducible, maintained, covers the packages attackers imitate; one allowed host | Popular-but-new names miss the list until it is refreshed | The list is not refreshed for a year |
| D63 | Integrity check scope and privacy | Every public-registry lockfile entry, metadata cached per name@version under `.cache/fetch/`; a failed query counts as not checked; only public names and versions are sent | Direct dependencies only; opt-in key | Transitive tampering is caught; repeat runs make no calls; private names never leave the machine | First run on a large lockfile makes one call per entry (about 950 for goof) | Registry rate limits, or a bulk metadata endpoint |
| D64 | Weak integrity hash reporting | One informational signal per lockfile with the count and first names; full list in its evidence | One signal per entry | A sha1-only entry is not a tamper sign; 416 entries in goof would bury real signals | The report lists names only through evidence | Owners ask for per-entry findings |
| D66 | Egress scan | `redact.mask()` then Gitleaks stdin with our config and `--ignore-gitleaks-allow`; scan failure or a surviving hit blocks the call | Regex masking only; Gitleaks only; continue unmasked when the scanner fails | Same detector as s3; a `gitleaks:allow` comment cannot hide a value from it; fail closed | About 0.4 s per scanned text (one per tool result) | A secret no rule recognises still passes (R2 says so) |
| D67 | Budget semantics | `max_input_tokens` per request (4 characters per token, checked before sending); `max_output_tokens` per request, a cut answer is `budget`; the repair attempt counts as a turn | Provider-reported tokens only; a total across the call | Checked before anything is sent; no provider tokenizer needed | The estimate is rough | A provider tokenizer is added |
| D68 | Replay cache key | SHA-256 of provider, model, settings and messages with the boundary blanked, in `.cache/replay/` | Key with the boundary; per-run cache | A replay matches the same request under a new random boundary; shared across runs | A changed prompt or input is a miss (correct: it is a new request) | Prompts change often during eval tuning |
| D65 | Typosquat age rule | A lookalike is flagged only when the registry's `time.created` does not show it predating every popular name it resembles; unknown dates keep the signal | Hyphen-only exception; allow-list; lower severity | A squat cannot predate its target (2017 `crossenv` after `cross-env`; 2012 `npmconf` before 2017 `npm-conf`); one cached query per name | One extra registry query per lookalike and per popular name it resembles | An attacker reuses an old abandoned name (account takeover is the hijacked-update rule's job) |
| D69 | Agent models (free tiers) | Triage Analyst and Rebuttal on Groq `openai/gpt-oss-120b`; Challenger on Groq `qwen/qwen3.8-27b` | One model for both; DeepSeek or paid Gemini for the Challenger | Two model families, both free, separate daily quotas; gpt-oss-120b answered 10 of 10 triage runs right in the first eval | Free quotas (8,000 tokens a minute, 200,000 a day per model) cap a run at about 27 agent calls a day | A paid tier, or a model with better hold-out counts |
| D70 | Fallback model | Gemini free tier answers a request the agent's own model failed, always on once a key and model id are set; owner accepts training and human review of prompts; calls it answered are listed and flagged | No fallback; paid Gemini; fallback only for public repos | Runs finish on free quotas | Analysed code may be used by Google for training | The owner moves to a paid tier |
| D71 | Approval API stack | FastAPI 0.165.2 and uvicorn 0.55.0, pinned; served by `guardian ui` on 127.0.0.1 only, Host header allow-list, JSON bodies only; approvals in `approvals.json` written only by `api/routes_approval.py` | Flask; stdlib `http.server`; CLI approvals | Pydantic request models refuse unknown fields; a test client for every gate; the API phase 7 extends | Two runtime dependencies (FastAPI also pulls `opentelemetry-api`, the API package only: no exporter, nothing sent); no login, so the server binds loopback only | The UI needs remote or multi-user access |
| D72 | Scanning components only a plugin found | s3 runs Grype on a purl list of components no Syft artifact covers, same database snapshot, raw output kept, tool label `grype-purls` (owner, 2026-12-07) | Leave them unscanned as a recorded gap; one Grype run on a purl list of every component | Pins Syft cannot read (PEP 621, Pipfile) get findings and plans; Syft's file locations stay on everything Syft found; the distinct label keeps s6 honest | OSV-Scanner reads none of these files, so their findings come from one scanner; s6 cannot confirm their fixes | Syft or OSV-Scanner read these formats |
| D73 | Upgrade Reviewer budget | `[agents] review_max = 5`; actionable plans ranked majors first, then highest finding score; the unreviewed count is a note (owner, 2026-12-07) | One review per plan, uncapped; reviews only for majors | Bounded worst case; majors break apps most often | Minor and patch upgrades past the cap get no AI opinion | Quotas allow more calls |
| D74 | Where reviews live | The plans step runs before the agent stage; reviews are stored in `steps/s5.json` keyed by plan id and shown in the report the A1 reviewer reads; plan and approval code never read them (owner, 2026-12-07; the approval API stays outside R8's readers) | Reviews in `plans.json`; a separate review step after A1 | Plans stay code-only and hash-stable (R8); the reviewer sees the exact plan a human approves | s5 depends on the plans step having run | A plan ever needs to change after review |
| D75 | Inspector base version | The `--base-ref` lockfile's version when given and different, else the highest published version below (registry metadata, `version_key` order), else "no base version" (owner, 2026-12-07) | Always the previous release; no diff | The base ref is what the team ran before; the previous release shows what one update added | A yanked or skipped release can make the diff larger than the change the team took | Registries expose publish times reliably for every ecosystem |
| D76 | Run API and progress | `api/routes_runs.py` under `/api`: `POST /runs` checks the target with no fetch and queues it; one background worker runs one run at a time through `steps/sequence.py`; progress is appended to `runs/<id>/events.jsonl` (step started, step finished with status, seconds and counts, each agent call mirrored from its audit event, run finished) and streamed as server-sent events in file order; read routes return stored files as they are; a run without events (older runs) shows counts and summaries made from its step files by the same `sequence.describe` the events use; the API never computes a score or a verdict; it serves `steps/s5.json` for display only, so `api/routes_runs.py` and `steps/sequence.py` join R8's allowed readers (`contract/test_scores_unchanged_by_agents`), the approval routes stay outside | WebSocket; an in-memory queue; polling `run.json` | One file is the order (a timestamp merge with `audit.jsonl` misordered events on Windows' clock); a page opened late or after a restart replays the same events; stdlib only | A restart mid-run leaves the run `interrupted` (shown, never resumed); runs queue one at a time | Runs need to share the machine, or resume after a restart |
| D77 | Product frontend (owner, 2026-12-07) | Top-level `frontend/`: Vite, React, TypeScript, react-router, exact versions in `package-lock.json`, installed with `npm ci`; own design tokens in plain CSS modules, no UI kit, CSS framework or icon font; dev server proxies `/api` to FastAPI; `guardian ui` serves the built `frontend/dist/` with client routes falling back to `index.html` | Plain HTML and JavaScript in `guardian/ui/` with no build step; a component kit | A crafted product needs components, routing and types; the build output is static files with no runtime server | A Node toolchain for building the UI (never for analysed repos); a build step before `guardian ui` shows pages | The UI needs server rendering or remote users |
| D78 | Browser checks of the web app (owner, 2026-12-08) | Playwright for Python 1.65.3 as a dev dependency, driving the installed Microsoft Edge (`channel="msedge"`, no browser download); `scripts/ui_check.py` reads a stored run's pages at 360 and 1440px in light and dark and reports page overflow, focus stops without a ring and controls under 44px; it clicks nothing that changes a run | Headless Edge from the command line; Playwright for Node in `frontend/`; checks by hand only | Keyboard, focus and size checks need a driven browser that reads computed styles; Python keeps it beside the other scripts under uv; the installed browser avoids a download outside the workspace | One more dev dependency; Edge must be installed; approvals in a click-through stay a local, owner-requested check on run copies (safety.md: no helper approves) | Edge is missing on a machine, or the UI needs checks in other browsers |
| D56 | Sandbox base images | `node:22-bookworm-slim` (Node 22 LTS) and `python:3.11-slim-bookworm`, linux/amd64, pinned by digest in `tools.lock` | Node 24, Python 3.12; full images | LTS runtimes; Python matches D1; slim keeps pulls small | Projects needing newer runtimes fail honestly in s6 | A test target needs another runtime (per-plugin image choice) |

## 14. Earlier prototype work

This design draws on lessons from an earlier hackathon prototype built with a team. Code reuse, attribution and the prompt review are tracked in private notes, not in this document.

## 15. What already exists, and how this differs

Parts of this pipeline exist as products and open-source tools. What this project adds is openness, local operation, a plugin boundary and evidence discipline.

| Tool | What the sources show | How this project differs |
|---|---|---|
| Snyk Evo Remediation Agent | Open preview. Plans fixes from Snyk findings, applies them in a hosted sandbox, checks builds, tests and rescans, opens a PR and does not merge. | Commercial and hosted. This project is local, open and ecosystem-pluggable. |
| Endor Labs upgrade impact analysis | Rates each upgrade High, Medium or Low remediation risk from breaking-change and conflict checks. No upgrades for container or GitHub Actions dependencies. | Commercial. This project does not predict breakage; it tests the fix. |
| Socket and the SocketAI study | Reachability-based prioritisation; static prescreen plus LLM review for malicious npm packages. | Fix validation is not described in the pages opened. |
| OSV-Scanner fix | Open-source in-place, relax and override strategies for npm and Maven. | Experimental; no sandbox, agents or Python. |
| GuardDog | Open-source malicious-package heuristics for PyPI and npm. | Detection only; a possible extra signal source, run in the sandbox. |
| VulnBump | Benchmark of 307 upgrade tasks across Maven, Gradle, npm, Yarn, pip and Poetry; pass only after install, rescan, build and tests; harness and 43 evaluation cases open-sourced. | An evaluation method, not a competitor. |
| Gitleaks, TruffleHog | Open-source leak scanners. | This project wraps Gitleaks with a field allow-list, a scanner the repo cannot configure, and findings in the same evidence, scoring and approval model. |

- **VulnBump caveat:** its judge is Snyk Open Source, and it does not penalise newly introduced vulnerabilities. A run judged with Grype and OSV-Scanner is not comparable to Snyk's published pass rates (90.2%, 77.5% and 59.6%, vendor-reported).
- **Not re-checked:** Dependabot, Renovate, GitHub Copilot Autofix, OpenSSF Scorecard, OpenSSF Package Analysis, deps.dev.

**Positioning:** an open-source, local, ecosystem-pluggable tool that follows the same fix, test and rescan loop. It differs in three ways:
1. every fact is tool evidence, and every AI quote is checked;
2. unknowns stay unknown;
3. every fix, lockfile included, is bound to hashes a human approved.

## 16. Claims you can honestly make

**Claims:**
- "Generic detection and scoring for any ecosystem Syft and the scanners support, with tool versions pinned; remediation and sandbox verification for npm and Python (pinned requirements); new ecosystems added by adding one folder, proven by a contract test."
- "Detects committed secrets in files and git history. Values are never stored (proven by a planted-secret test), never auto-fixed, never live-verified. Values matching the scanner's rules are masked before any model call."
- "The analysed repo cannot configure the scanners or registries used to judge it (proven by a config-sweep fixture)."
- "AI opinions are advisory, evidence-cited and quote-checked under fourteen enforced rules; scores and verdicts are computed by code."
- "Agent accuracy is reported as counts on a labelled hold-out set, with the model and date."
- "Every fix is bound to hashes a human approved: the plan intent, and the combined set including its lockfile; the sandbox installs exactly that lockfile."

**Do not claim:**
- "supports any language";
- detection of bugs in your own code;
- that no secret can ever reach a model (only values matching the scanner's rules are caught);
- live-secret verification;
- function-level reachability;
- being the first or only tool of its kind;
- results comparable to Snyk's published VulnBump numbers;
- agent accuracy beyond the fixtures.

## 17. Phase 0 checks

Write each answer into `docs/SAFETY.md`.

| Item | Already verified on the latest source or docs | Still to confirm on the pinned version |
|---|---|---|
| Gitleaks config precedence; `.gitleaksignore` loading; `--ignore-gitleaks-allow`; stdout report | yes (REVIEW_DECISIONS V1 to V5) | behaviour of the pinned release; `gitleaks git` on a no-checkout clone |
| Gitleaks JSON fields (`Line` excluded) | yes (V6) | field list of the pinned release |
| OSV-Scanner `osv-scanner.toml` and `--config` override | yes (V9) | pinned release; offline flags and database sizes |
| Syft and Grype config lookup and `-c` | yes (V10) | pinned releases; that our empty working dir and HOME suppress repo configs |
| `npm ci` lockfile mismatch error | yes (V11) | npm version in the pinned sandbox image |
| Hostile `.npmrc` ignored once moved aside | no | yes |
| npm registry `dist.integrity` / `dist.shasum`; PyPI JSON API hashes | no | yes |
| Grype database pinning with a fixed cache dir and auto-update off | docs only | yes |
| Syft behaviours listed in Task 1, Maven depth | no | yes |
| VulnBump cases: which are public, licence | no | yes |
| Model provider terms for code in prompts (Groq, Gemini, DeepSeek) | no | yes |
| Structured JSON output per provider and pinned model | no | yes (phase 4) |

## Sources

- OSV-Scanner repo: https://github.com/google/osv-scanner
- OSV-Scanner guided remediation: https://google.github.io/osv-scanner/experimental/guided-remediation/
- OSV-Scanner configuration (`osv-scanner.toml`, `--config`): https://google.github.io/osv-scanner/configuration/
- OSV-Scanner offline mode: https://google.github.io/osv-scanner/usage/offline-mode
- Syft configuration: https://oss.anchore.com/docs/reference/syft/configuration/
- Grype configuration: https://oss.anchore.com/docs/reference/grype/configuration/
- Anchore, Syft Java capabilities: https://oss.anchore.com/docs/capabilities/java
- Gitleaks README and source (`cmd/root.go`, `report/finding.go`, `config/rule.go`, `detect/detect.go`): https://github.com/gitleaks/gitleaks
- Harness, Gitleaks scanner reference: https://developer.harness.io/security-testing-orchestration/use-sto/sto-scanner-configuration/gitleaks-scanner-reference
- TruffleHog flags and licence, release v3.3.1 (old; re-check): https://beta.pkg.go.dev/github.com/trufflesecurity/trufflehog/v3@v3.3.1
- npm ci: https://docs.npmjs.com/cli/v10/commands/npm-ci
- npm cli issue on lockfile validation in `npm ci`: https://github.com/npm/cli/issues/2701
- pnpm 11.4 release notes: https://pnpm.io/blog/releases/11.4
- Chainguard, npm supply-chain attacks: https://www.chainguard.dev/supply-chain-security-101/npm-supply-chain-attacks
- OWASP npm security cheat sheet: https://cheatsheetseries.owasp.org/cheatsheets/NPM_Security_Cheat_Sheet.html
- Socket, vulnerability prioritisation: https://socket.dev/glossary/vulnerability-prioritization
- Vulnerability Management Chaining (KEV, EPSS, CVSS): https://arxiv.org/html/2506.01220v3
- OX Security, prioritisation beyond CVSS: https://www.ox.security/academy/code-security/vulnerability-prioritization-beyond-cvss-epss-kev-and-reachability/
- Zahan et al. (NC State, Socket), LLMs to detect npm malicious packages: https://arxiv.org/html/2403.12196v3
- GuardDog: https://github.com/datadog/guarddog, https://securitylabs.datadoghq.com/articles/guarddog-3-0-release/
- Snyk, VulnBump: https://snyk.io/blog/vulnbump/
- Snyk, Evo Remediation Agent: https://snyk.io/blog/evo-remediation-agent-open-preview/
- Endor Labs, upgrade impact analysis: https://docs.endorlabs.com/risk-remediation/upgrade-impact-analysis
- Secret scanning tutorial and comparison (secondary): https://tech-insider.org/trufflehog-gitleaks-secret-scanning-setup-2026/, https://tech-insider.org/trufflehog-vs-gitleaks-vs-gitguardian-2026/
- OWASP LLM Top 10 mitigations (Radware summary): https://www.radware.com/cyberpedia/owasp-top-llm/
- SC Media, securing AI applications in production: https://www.scworld.com/implementation-guides/how-to-secure-ai-applications-in-production
