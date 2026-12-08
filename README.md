# Supply Guardian

A local, open-source tool that analyses a repository's software supply chain: discover, detect, prioritise, remediate and validate. The core is ecosystem-neutral; each ecosystem is a plugin folder (npm and Python first).

Status: in development. Phases 0 to 4 are done (tool setup, intake, SBOM and dependency graph, vulnerabilities, leaks and signals, scoring, report, npm plugin, AI opinions); phase 5 (fix plans, approval gates, sandbox validation) is done, with live sandbox runs waiting for Docker; phase 6 (Python plugin, Package Inspector, Upgrade Reviewer) is built, with the hold-out evaluation of the full agent roster in progress. Design: `docs/DESIGN.md`; plan and status per phase: `docs/PHASES.md`.

## Setup

Requirements: Python 3.11, [uv](https://docs.astral.sh/uv/), git.

```
uv sync                                  # creates .venv/ from uv.lock (cache in .cache/uv/)
uv run python scripts/setup_tools.py     # downloads the pinned scanners into tools/bin/ and checks each SHA-256
```

`scripts/setup_tools.py` installs exactly the versions in `tools/tools.lock` (Syft, Grype, OSV-Scanner, Gitleaks) for Windows, Linux or macOS. A download whose SHA-256 differs from the lock file is deleted and nothing is installed. Run it again with `--force` to reinstall.

pip users can install the runtime dependencies from `requirements.txt`, which is exported from `uv.lock`:

```
uv export --frozen --no-dev --no-emit-project --no-hashes --no-annotate --format requirements-txt -o requirements.txt
```

Analyse a repository (git URL on an allowed host, a `.zip`, or a folder). The target is always given on the command line; nothing is fetched before consent is recorded:

```
uv run guardian run <target> --consent-by "<your name>" [--ref <commit>] [--base-ref <commit>] [--config my.toml]
```

Each run writes `runs/<id>/` (`run.json`, `steps/sN.json`, `raw/`, `audit.jsonl`). The run currently covers s1 intake (snapshot and routing), s2 inventory (Syft SBOM: `raw/syft.json`, `raw/sbom.cdx.json`, components and edges in `steps/s2.json`) and s3 vulnerabilities (Grype on the SBOM and OSV-Scanner on the source, both offline on one dated database snapshot: `raw/grype.json`, `raw/osv.json`, `raw/db_versions.json`, merged findings in `steps/s3.json`) and s4 prioritise (each finding scored from severity, CISA KEV and FIRST EPSS, reachability, exposure and fix availability, with each factor's grade, the band and a confidence that drops with every unknown factor: `steps/s4.json`, the feeds used in `raw/intel/`), leaks in s3 (Gitleaks on a no-checkout clone of the full history, with our config and none of the repo's ignore files, plus `rules/files.py` for committed `.env` and key files and secret-named values in Dockerfiles and workflows; the report keeps only allow-listed fields in `raw/gitleaks.json` and a vendor prefix such as `AKIA`, never the value; Gitleaks does not scan commit messages), signals in s3 from `rules/docker.py` and `rules/ci.py` (base image on `latest` or no tag, a download piped into a shell, a third-party GitHub Action not pinned to a commit SHA; each scored as kind `signal`), then s8 report, which always runs: `report.html` (open it in a browser; self-contained, no scripts or outside requests) and `report.json` with the same facts. Each finding shows its package and dependency path, every CVSS score the tools gave with the chosen one marked, each score factor with its grade and basis, the band, the confidence and links to the evidence in `raw/`; later steps are added phase by phase.

**npm plugin** (`guardian/packages/npm/`, loaded by default): reads `package-lock.json` and `npm-shrinkwrap.json` (v1, v2, v3) for direct and dev flags, lockfile lines, bundled packages and every dependency edge, including the project's edges to its devDependencies that Syft leaves out. In s3 it adds package signals: a name one or two edits from a popular package (typosquat, list from `npm-high-impact`), install scripts, packages resolved outside the configured registry, a lockfile integrity hash that differs from the registry's, and one "weak integrity hash" note per lockfile with sha1-only entries; `npm install` instead of `npm ci` in Dockerfiles and workflows; literal tokens in `.npmrc` files (secret, value never kept). In s4 it searches the app's own source for `require` and `import`: an imported package is R1, a direct dependency no file imports is R0 (search, not proof). yarn and pnpm lockfiles stay with Syft's generic inventory.

The integrity check asks the configured registry (`[registries] npm`) once per public package and version and caches each answer in `.cache/fetch/`, so the first run on a large lockfile makes one request per entry and later runs none. Only a public package's name and version are sent: the project's own name, workspace members, packages resolved from anywhere else and scopes an `.npmrc` maps to a private registry are never queried and are counted as not checked. A failed query is counted as not checked, never as clean. The lockfile's `resolved` URL is never fetched.

**Python plugin** (`guardian/packages/python/`, loaded by default). What v1 does per file:

| File | Inventory | Vulnerabilities | Plans |
|---|---|---|---|
| `requirements*.txt`, any `.txt` in `requirements/`, `-r` includes | `==` and `===` pins with direct flag and line; unpinned, URL, editable (`-e`) and constraint (`-c`) lines are gaps with the reason | Syft's SBOM (Grype) and OSV-Scanner; pins only the plugin reads (includes) by Grype on a purl list | `==` pins rewritten in place (`replace_line`); hashed pins (`--hash`) and unpinned entries are manual |
| `pyproject.toml` (PEP 621 `[project]`) | `==` pins added (Syft reads none), dev unknown for optional dependencies | Grype on a purl list only (OSV-Scanner reads no PEP 621 file) | manual: "format not supported in v1" |
| `Pipfile` | `==` pins added (Syft reads none), `[dev-packages]` as dev | Grype on a purl list only | manual: "format not supported in v1" |
| `Pipfile.lock`, `poetry.lock`, `uv.lock`, `setup.py` | Syft's generic inventory | Grype and OSV-Scanner where they read the file | manual: "format not supported in v1" |
| a package in none of these | Syft's generic inventory | as Syft found it | manual: "transitive dependency not pinned in requirements" |

Index URLs with a password or token in requirements files, `pip.conf`, `pip.ini`, `Pipfile` or `pyproject.toml` are secrets (value never kept). In s4 an app import of a distribution's module (`import requests`, `from jinja2 import ...`; `python-<name>` also matches `<name>`) is R1; no import found stays unknown, never R0, because a distribution's module name can differ (`PyYAML` installs `yaml`). Requirements pins are their own lock, so a Python set needs no relock and can be approved without Docker: `pip.conf` and `pip.ini` are moved out of the set's copy and index options (`-i`, `--extra-index-url`, `--find-links`, `--trusted-host`, `--no-index`) are removed from its requirements files, each listed in the set. s6 installs every `requirements*.txt` per folder in `python:3.11-slim-bookworm` with `pip install --user --isolated` from `[registries] pypi`, wheels only while `[sandbox] scripts` is off, and runs `pytest` offline when a requirements file lists it.

Components a plugin found but no Syft artifact covers are scanned by Grype a second time from `raw/plugin-purls.txt` (`raw/grype-purls.json`, tool label `grype-purls`); s6's rescan never counts those findings fixed.

**AI opinions (s5, optional).** Copy `.env.example` to `.env` and fill in the key of the provider named in `[agents] provider` (default Groq: `openai/gpt-oss-120b`, with the Challenger on `qwen/qwen3.8-27b` so the two agents come from different model families; add `GEMINI_API_KEY` and set `[agents] fallback_model` to let Gemini's free tier answer when Groq fails or hits its quota, which sends prompts to a service that may train on them). Without a key s5 is `not_run`, the report says so, and every score is the same. With a key, the top `[agents] triage_top_n` vulnerability findings by score get a Triage Analyst opinion (affected yes, no or unclear), a Challenger reviews the risky ones, and a disagreement is shown as disputed; up to `inspect_max` packages a rule flagged (install script, look-alike name) get a Package Inspector opinion (suspicious, benign or unclear) from their own files, compared with the version the base ref used or the release before; up to `review_max` fix plans, major upgrades first, get an Upgrade Reviewer opinion on breaking risk (low, medium, high or unclear) from the target version's changelog and the app's own calls. Package archives are downloaded by Guardian itself, checked against the registry's hashes, stored in `raw/fetched/` and only read, never unpacked or run; a package's README, description or changelog never counts as evidence that it is safe. Secrets, Dockerfile and CI findings never go to a model. Every prompt is masked first (vendor token patterns, then a Gitleaks scan; a failed scan blocks the call), agents can only read the analysed copy through read-only tools, each claim must cite evidence ids the run holds, and no score, plan or verdict ever reads agent output. Records are in `raw/agents/`, one audit event per call in `audit.jsonl`, and answers are cached in `.cache/replay/`. Check the provider's data terms first (`docs/SAFETY.md`, Model providers): turn on Zero Data Retention for Groq, and never send code to the free Gemini tier.

**Fix plans (s5, before the agents).** `steps/plans.json` holds one plan per vulnerable package: the lowest published fixed version, never below an installed one, that fixes every advisory with a fix (from the scanners' fixed versions; the sandbox rescan confirms it), the advisories with no fix, a flag when the major version changes, and the edits. npm plans change `package.json`: a direct dependency's version when its own installed copy is vulnerable (keeping `^` or `~`), and `overrides` for copies installed under other packages (`"$name"` when a direct dependency sets the version); versions compare in semver order, so a prerelease never stands in for its release. A plan stays manual, with its reason, when no fix is published, no single version fixes every advisory, the spec is not a plain registry version (git, tag, range, alias), the package type has no plugin edits in v1, or the finding is a secret (rotate it at the issuer; history is never rewritten). Each plan carries a `plan_hash` over its intent; plans are made by code and never read agent output.

**Web app.** `frontend/` is the browser app: start a run, watch each step's results arrive, read every finding with its path, score factors, evidence and AI opinion, and decide Gates A1 and A2. Build it once (Node 22.22 or later, as react-router requires; this installs only the app's own pinned packages, never an analysed repo's):

```
cd frontend && npm ci && npm run build
uv run guardian ui        # then open http://127.0.0.1:8765/
```

For frontend work, `npm run dev` serves it on 127.0.0.1:5173 with `/api` proxied to `guardian ui`. Without a build, `guardian ui` serves the API alone.

To check the built app in a browser, with `guardian ui` running and Microsoft Edge installed: `uv run python scripts/ui_check.py --run <run id>`. It opens every page of that run at 360 and 1440px in light and dark, and reports page-wide sideways scroll, focus stops without a visible ring and controls under 44px. It only reads; add `--shots <folder>` to keep a screenshot of each page.

**Approval gates (A1, A2).** Plans change nothing until a named person approves them over HTTP, from the web app or directly. Start the local API with `uv run guardian ui` (127.0.0.1:8765 only; no login, so it never listens on other interfaces), then:

```
GET  /api/runs/<id>/gates                     plans with plan_hash, conflicts, standing decisions, sets
POST /api/runs/<id>/plans/<plan>/decision     {"plan_hash": "...", "decision": "approve|reject|defer|acknowledge", "name": "..."}
POST /api/runs/<id>/sets                      build the set from the approved plans: edits, one relock, combined diff, set_hash
GET  /api/runs/<id>/sets/<set>                the set with its diff (lockfile included)
POST /api/runs/<id>/sets/<set>/decision       {"set_hash": "...", "decision": "approve|reject", "name": "..."}
```

**Run API.** The same server starts and reads runs. Runs execute one at a time in a background worker through the same step sequence as `guardian run`, and each run's progress is appended to `runs/<id>/events.jsonl`:

```
POST /api/runs                                {"target": "...", "consent_by": "...", "ref": "...", "base_ref": "..."}; 422 for a refused target
GET  /api/runs                                every run, newest first: state (queued, running, finished, failed, interrupted, incomplete) and steps
GET  /api/runs/<id>                           one run with each step's status, seconds, counts and summary (older runs: from the step files)
GET  /api/runs/<id>/events                    server-sent events: step_started, step_finished, agent_call, run_finished
GET  /api/runs/<id>/steps/<s1..s8|plans>      the stored steps/<step>.json as is
GET  /api/runs/<id>/evidence/<E0001>          one evidence record
GET  /api/runs/<id>/paths[?purl=...]         shortest dependency path to each vulnerable purl (or to one purl)
GET  /api/runs/<id>/raw/<path>                a raw tool output file under raw/
GET  /api/runs/<id>/report.html|report.json   the report
GET  /api/preflight?target=...                what a run would fetch and send, from config; nothing is fetched
GET  /api/settings                            providers and whether each key is present (never its value), models, tokens used today
```

A1 is refused when the `plan_hash` differs from the stored plan, for anything but `acknowledge` on a manual plan, and for a plan that changes the same package as an approved one. A2 is refused when the `set_hash` differs (also when a stored set file was edited), when the set lockfile was not prepared (the npm relock runs only in the Docker sandbox, so without Docker no npm set can be approved), or when a plan in the set is no longer approved. Every decision is appended to `approvals.json` and to the hash-chained `audit.jsonl`; the latest decision per plan or set stands. Only `guardian/api/routes_approval.py` writes approvals (`tests/contract/test_only_http_approves.py`).

**Sandbox validation (s6).** After A2, `uv run guardian step s6 --run <id> --set <A000N>` validates the approved set in Docker (`node:22-bookworm-slim` pinned by digest in `tools/tools.lock`): non-root user, read-only root with a tmpfs, all capabilities dropped, no new privileges, memory, CPU and process limits, the work folder as the only mount, never the Docker socket. It refuses a set whose `set_hash` or stored files changed since A2, copies the set's files byte for byte, runs `npm ci` with scripts off (network on), the build script if there is one, and `npm test` with no network, checks the installed lockfile still equals the approved one, and rescans with the same scanners on the database snapshot s3 recorded (never another). The verdict is code: FAILED if any check fails, PARTIAL if any check did not run or warned, VERIFIED only when all pass; an advisory counts as fixed only if a scanner that reported it before ran after. On FAILED each plan is retried alone to find the one that broke the set. Repo `.npmrc` files are moved out of the throwaway copy first and listed. Without Docker every sandbox check is `not_run` ("Docker not installed") and `guardian run` records s6 as `not_run` with that reason.

KEV and EPSS are fetched at most once a day into `.cache/intel/<date>/` (`[intel] cache_days`); EPSS is asked only for CVEs not cached yet. If a feed is off or unreachable, s4 still scores every finding, uses the exploitability prior and reports `inconclusive`.

Vulnerability databases live in `.cache/db/<date>/` and are shared by all runs. The first run of a day with no snapshot newer than `[scanners] db_max_age_days` downloads the Grype database (about 3.6 GB) and the OSV databases for the ecosystems the target uses; later runs reuse it offline. OSV-Scanner always runs with `--no-resolve` and `--no-call-analysis all`, so it neither resolves dependencies over the network nor builds the analysed code. A snapshot is deleted only when a newer one is created and no run in `runs/` names it.

Check the environment:

```
uv run guardian doctor     # Python 3.11, git, the four pinned scanners, Docker daemon and permissions, pinned sandbox images
```

It prints one line per check and exits 1 if any check fails. Docker is needed from the sandbox step on (install Docker Desktop with WSL 2 on Windows, or Docker Engine); the sandbox images are pulled by digest from `tools/tools.lock`.

Phase 0 tool probe (re-records the real output of each pinned tool on the test fixtures, and can run the four tools on any GitHub repo):

```
uv run python scripts/probe_tools.py                                  # all stages on the fixtures
uv run python scripts/probe_tools.py --target <github url> --ref <commit>
```

Everything the project downloads or writes stays inside this folder: `tools/bin/`, `.cache/`, `runs/`, `results/`.

## Checks

```
uv run pytest
uv run ruff check
uv run ruff format --check
uv run mypy guardian/ scripts/
```

Agent evaluation (needs the provider key in `.env`; each labelled case in `tests/agents/eval/cases.toml` runs three times and the result is a count per agent, such as "matched the label in 27 of 36 runs"):

```
uv run python -m tests.agents.eval.runner --runs 3
uv run python -m tests.agents.eval.runner --runs 3 --split holdout --agent package_inspector
```

`--split tune|holdout|all` and `--agent triage_analyst|challenger|package_inspector|upgrade_reviewer|all` pick the cases, so one agent's hold-out set fits a day's free quota. Package Inspector and Upgrade Reviewer cases use synthetic packages served by a local mock registry; nothing is downloaded.
