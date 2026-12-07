# Phase 6 verification record

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (`tools/tools.lock`). Windows 11, Python 3.11.6. Tests scan with the database snapshot `2026-11-27` (pinned in `tests/conftest.py`); the goof runs used `2026-12-06`. Docker is not installed: every live sandbox check stays `not_run`.

## Module: python plugin (2026-12-07)

Contents: `guardian/packages/python/` (`__init__.py`, `detect.py`, `inventory.py`, `reachability.py`, `agent_tools.py`, `leaks.py`, `remedy.py`, `sandbox.py`, `knowledge.md`); the plugin-only purl scan in `steps/s3_risks.py` and `core/scanners.py` `grype_purls` (owner decision D72); `steps/s2_inventory.py` `SYFT`. Design v3.15.

### Probe before code

| Probe | Result |
|---|---|
| Grype 0.122.1 `purl:<file>` with `pkg:pypi/jinja2@2.10` on snapshot `2026-11-27` | exit 0, 6 matches: GHSA-462w-v97r-4m45, GHSA-cpwx-vrp4-4pq7, GHSA-g3rq-g295-4j3m, GHSA-h5c8-rqwp-cp95, GHSA-h75v-3vvj-5mfj, GHSA-q2x7-8rv6-6q7h, equal to `tests/expected/python-pyproject-app.toml`; each match has `"locations": null` (B-065); recorded as `tests/fixtures/tool-output/grype-0.122.1/python-pyproject-app.purls.grype.json` (paths scrubbed; a first recording from the session scratch folder kept a short path, B-066) |
| Syft 1.57.2 on a scratch repo of Python files | names PEP 503 normalised (`zope.interface` -> `zope-interface`, `my_pkg[extra1]` -> `my-pkg`); `===` read; `==1.*`, `>=`, URL, `-e`, VCS lines dropped silently; `-r sub/base.txt` not followed; `Pipfile` not read; `Pipfile.lock` `default` only (`develop` dropped); `poetry.lock`, `uv.lock`, `setup.py` pins read. Written to `docs/SAFETY.md` |
| Components no Syft artifact covers in the stored goof runs | 0 of 987 in each of the last three runs: the purl scan does not run on goof, so goof's s3 counts cannot change from D72 |

### Tests (DESIGN.md sections 3 Task 4, 6, 11)

Written first; the first run failed with `ModuleNotFoundError: No module named 'guardian.packages.python'` (plugin tests) and `AttributeError: ... has no attribute 'grype_purls'` / `'GRYPE_PURLS'` (s3 and s6 tests).

| Test | Promise | Known answer |
|---|---|---|
| `packages/python/test_python.py` (routing, names, PEP 440) | requirements, PEP 621, Pipfile and lockfiles routed, installed copies not; PEP 503 names; PEP 440 order | PEP 440 "Summary of permitted suffixes and relative ordering" example list; Syft probe names |
| `packages/python/test_python.py` (requirements, pyproject, Pipfile) | pins with first line, gaps with reasons, includes once, escape refused | `tests/expected/python-app.toml`, `python-pyproject-app.toml` (lines added from the fixture files) |
| `packages/python/test_python.py` (inventory through s2) | direct, dev, lines, `found_by`; PEP 621 and Pipfile pins added; Syft's lockfile components untouched | `tests/expected/python-app.toml`; SAFETY.md Syft facts |
| `packages/python/test_python.py` (leaks, reachability, tools) | index-URL credentials found, values never stored; R1 only; call sites through bound names | planted fake values; `python-app/app.py` line 1 |
| `packages/python/test_python.py` (plans, sandbox) | `replace_line` per pin; manual reasons word for word from Task 4; index options stripped with line endings kept; pip.conf moved aside; pip flags; pytest only when listed | DESIGN.md section 3 Task 4 and Task 5 |
| `steps/test_s3_risks.py` (purl scan) | plugin-only components listed and scanned on the snapshot; none means no third scan; failure is inconclusive; Grype-purls fix preferred like Grype | recorded purl output; expected jinja2 advisories |
| `steps/test_s6_sandbox.py::test_purl_scan_finding_is_never_fixed_by_a_syft_rescan` | D21 with D72: a grype-purls-only finding stays unconfirmed | design rule |
| `steps/test_python_scope.py` | PEP 621 and Pipfile projects inventory, scan (real Grype on the pinned snapshot) and get manual plans with "format not supported in v1" | expected advisories of `python-pyproject-app` (6) and `python-app` urllib3 (14) |

### Break-to-prove

52 mutations over the PEP 508 pin pattern, URL and `@` requirements, continuations, `-r` cycles and escapes, constraints and editable lines, PEP 621 and Pipfile dev flags, the build merge (B-067), the PEP 440 key (epoch, pre, post, dev, local), the plan order (hashes, edits, v1 files, not pinned, transitive), index-option stripping and CRLF, pip.conf moving, the pip flags, the pytest rule, leaks (password, token user, `${VAR}`), imports and call sites, R1 without R0, the purl scan (listing, label, fix preference, failure status), `PackageType.vendored` and both plugins' vendor folders, and the plans invariant. First pass 46 of 47 (survivor: B-068); the review's changes added 5, one survived (B-070); after both fixes 52 of 52 caught. The B-069 fix (own commit) had 3 of 3 caught.

### Static checks and suite

| Check | Result |
|---|---|
| `uv run ruff check guardian tests scripts`, `ruff format --check` | clean |
| `uv run mypy guardian/` | no issues in 74 source files |
| `uv run pytest` | 1022 passed (629 s) |

The first full run failed 3 cases of `steps/test_invariants.py::test_plans_invariants` (python-app, mixed-app, hostile-config): the phase 5 invariant required every actionable edit to be in `package.json`. Python plans now edit requirements files, so the invariant checks that each edit is in a manifest s1 routed to the plan's plugin.

### Full module check (workflow 7b)

| Check | Result |
|---|---|
| Each output | goof steps compared with result 19 one by one (equal; see the end-to-end result); python-app and python-pyproject-app run through the CLI and compared with `tests/expected/` (components, lines, gaps, every advisory, plans) |
| Each test | promise docstrings; no network (recorded Grype purl output; scanners only on the pinned snapshot) |
| Dead and duplicate code | first scan: `installed_copy` duplicated in npm and Python, the `leaks` delegation, and the test helper `s2` copied from the npm tests. Fixed: `PackageType.vendored` in `core/base.py` (the generic `kind_of` skips `vendor_dirs`), both plugin copies removed, the Python `leaks` hook filters vendored paths, the test helper inlined. Second scan: no duplicates, no missing docstrings; candidates only the known FastAPI handlers, pytest and HTMLParser hooks |
| Leakage | Gitleaks over the files to commit: 0; over history: 1 (the known B-038 placeholder). Text scan: 0 hits in 322 files |
| Root cause | B-065 (`s3_risks.grype_records`), B-066 (`probe_tools.scrub`, won't fix), B-067 (`python/inventory.build`), B-068 and B-070 (tests), B-069 (`dbcache.add_missing_osv`, own commit `2c68841`) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| `inventory.build` dropped a component | Syft gives `pkg:pypi/Jinja2@2.10` and `pkg:pypi/jinja2@2.10`; one key, the second overwrote the first and left s2 | lists per key, every input component returned (B-067) |
| Same-purpose helper in two plugins | npm and Python each had `installed_copy`; plugins may not import each other | `PackageType.vendored`, used by the base `kind_of` (DESIGN section 6, `docs/ADDING_A_PACKAGE_TYPE.md`) |

Checked with no finding: every caller of `grype_records` (s3 with its tool label, s6 rescan with the default `grype`); s3 counts reach the report through the generic counts table; `refresh_lock` and `test_plan` run only on copies (`work/sets/<id>`, s6 work folders), so moving `pip.conf` never touches `src/`; credentials never reach a finding (host only); the purl list holds only public `pkg:pypi/name@version`.

### End-to-end result

`results/20-python-plugin/summary.md`: goof run `20261207T082918Z-a1eb`, s2, s3, s4 and plans equal to result 19 component by component and finding by finding (goof has no Python file: `plugin_purls` 0); s5 made live Groq calls again (result 19's all failed, so nothing was replayed). Python fixtures through the CLI with agents off: python-app `20261207T084407Z-219a` (2 pins with lines, flask gap, 20 findings all in the expected advisories, 2 `replace_line` plans, flask manual), python-pyproject-app `20261207T084133Z-0f0c` (jinja2 from PEP 621 found by `grype-purls` only, its 6 expected advisories, manual "format not supported in v1"). The first python-app run stopped on B-069, fixed in `2c68841`.

### git

`git status --porcelain` before the commit: `README.md`, `docs/ADDING_A_PACKAGE_TYPE.md`, `docs/BUGS.md`, `docs/CHANGELOG.md`, `docs/CODEMAP.md`, `docs/DESIGN.md`, `docs/PHASES.md`, `docs/SAFETY.md`, `guardian/core/base.py`, `guardian/core/scanners.py`, `guardian/packages/npm/__init__.py`, `guardian/packages/npm/detect.py`, `guardian/steps/s2_inventory.py`, `guardian/steps/s3_risks.py`, `tests/core/test_plugins.py`, `tests/expected/mixed-app.toml`, `tests/expected/python-app.toml`, `tests/expected/python-pyproject-app.toml`, `tests/steps/test_invariants.py`, `tests/steps/test_s3_risks.py`, `tests/steps/test_s6_sandbox.py`, `docs/verification/phase-6.md`, `guardian/packages/python/`, `results/20-python-plugin/`, `tests/fixtures/tool-output/grype-0.122.1/python-pyproject-app.purls.grype.json`, `tests/packages/python/`, `tests/steps/test_python_scope.py`. `git diff --name-status` shows only those paths. No path outside the workspace changed; `CLAUDE.md` and `.claude/` stay local.

## Module: more agents (2026-12-07)

Contents: `guardian/agents/packages.py` (archives and changelogs fetched by code into `raw/fetched/`), `agents/prompts/package_inspector.md` and `upgrade_reviewer.md`, `INSPECTOR` and `REVIEWER` specs with `Inspect` and `Upgrade` schemas, the orchestrator's `select_packages`, `select_plans`, `inspect`, `review` and `worst_case` with `review_max` (D73), the plans step before s5 with reviews in `steps/s5.json` and the report (D74), the `base_version` hook (`core/base.py`, npm base ref and `registry.previous_release`, D75), npm `list_package_files`, `read_package_file`, `read_diff`, capped archive reads in `core/safety.py`, the eval runner for four agents. Design v3.16.

### Probe before code

| Probe | Result |
|---|---|
| Packuments in `.cache/fetch/meta/` (cached by phase 3 runs) | 2 of 2 hold `versions` and `time`; D75 picks the previous release by `version_key` order (owner decision), so `time` is not read |
| npm tarball layout | not probed on a real archive (no tarball is cached and package downloads are not in the development network list); `safety.members` strips a top folder only when every member shares it, tested on synthetic `package/` archives. The first live Inspector call is the first real archive read |
| goof's signals in the result 20 run | 5 package signals, 4 with a purl (`npm-weak-integrity` names none); 3 CI and container signals |

### Tests (DESIGN.md sections 7 and 11)

The first recorded failing runs: the fetch guard test (B-071), `test_s8_invariants` on 4 fixtures (B-073) and the prompt-parts test for both new prompts.

| Test | Promise | Known answer |
|---|---|---|
| `agents/test_inspect_review.py` (12 tests) | R1 for both agents; D73 order and cap; D75 base fetched, or the reason kept; R7 README-only `benign` and changelog-only `low` become `unclear`; archive tools read only fetched copies and refuse an unreadable one (B-072); a dispute after one rebuttal (R9); calls equal `worst_case` with every agent at its cap; reviews in `steps/s5.json` and the report (D74, R14) | DESIGN.md section 7 rules; synthetic `left-pad` archives |
| `agents/eval/test_eval.py` (4 new, the rest extended to four agents) | at least 10 tuning and 4 hold-out cases per agent; labels each schema allows; every case runs through the harness offline; P01 fetches 1.0.1 and base 1.0.0; P03 has no base; U01 carries its changelog, U04 says none; `--agent` and `--split` pick the cases | the cases' own synthetic archives |
| `core/test_safety.py` (3) | `package/` stripped, `../` dropped; entry and byte caps; unreadable archive is `SafetyError` | hand-built tarballs |
| `packages/npm/test_npm.py` (3) | base ref version first; else the highest version below in semver order (1.10.0 over 1.9.0); first release none; private scope gets no base, no archive, no request (D63) | npm-app fixture lockfile; packument served by a mock |
| `contract/test_fake_ecosystem.py` (1) | a plugin without archive hooks gets an Inspector task saying why, nothing fetched | generic hook texts |
| `contract/test_config_sanity.py` (1) | `[agents]` caps, `review_max` included, are whole numbers | `config/guardian.toml` |
| `steps/test_s8_report.py` (1) | a number shown twice is checked per element (B-073) | `len.s5.reviews` |

Eval set: 28 new cases, all synthetic, hosts `.invalid`. Package Inspector P01 to P10 (tune) and PH01 to PH04 (hold-out): exfiltration at install, native build, harmless look-alike, credential read, base64 `eval`, README and comment injections, thank-you postinstall, missing install file, Node version check; hold-out DNS exfiltration, prebuilt-binary copy, injection in the package description with a `.bashrc` write, binary setup file. Upgrade Reviewer U01 to U10 and UH01 to UH04: removed API used and unused, patch checked, no changelog, behaviour change reached, Node engine drop, option renamed used and unused, changelog injection, minor feature; hold-out removed callback API, patch, app-comment injection, no changelog.

### Break-to-prove

36 mutations (`results/21-more-agents/raw/mutations-agents.json`) over selection, caps and order, the Challenger pick for `benign`, outcomes and labels, s5 counts and notes, changelog extraction and its self-description flag, base fetch, archive caching, npm base version and private scope, `previous_release` order, archive caps, path filter and errors, the B-072 converter, report blocks, the four spec rules, the generic hook, the B-073 parser and the runner's offline context and `--agent` filter. First pass 31 of 36 caught; the 5 survivors are B-075; after tightening 5 of 5 caught (`mutations-agents-retry.json`). 36 of 36.

### Static checks and suite

| Check | Result |
|---|---|
| `uv run ruff check guardian tests scripts`, `ruff format --check` | clean |
| `uv run mypy guardian/` | no issues in 75 source files |
| `uv run pytest` | 1080 passed (385 s); an earlier run before the last three tests: 1077 passed |

The first affected-tests run failed `test_s8_invariants` on 4 fixtures (B-073) and `test_prompts_carry_the_required_parts` for both new prompts (the phrase is "never evidence", as each prompt words the self-description rule for its own conclusion).

### Full module check (workflow 7b)

| Check | Result |
|---|---|
| Each output | goof steps compared with result 20 one by one (equal, `plan_hash` included); the selections the new agents would make on goof listed in the result; each eval case's task (versions fetched, base, changelog) checked by `test_eval` |
| Each test | promise docstrings; no network (mock registry transports only) |
| Dead and duplicate code | first scan: `tgz` copied in `test_inspect_review.py` and the eval runner, and a second mock registry there. Fixed: the test reuses `runner.tgz` through `runner.Registry`. Second scan: no duplicates, no missing docstrings; candidates only the known FastAPI handlers, pytest fixture and HTMLParser hooks |
| Leakage | Gitleaks over the files to commit: 0; over history: 1 (the known B-038 placeholder). Text scan: 0 hits in 327 files |
| Root cause | B-071 (`core/fetch.py` placement), B-072 (`npm/agent_tools.read_diff`), B-073 (`tests/steps/test_s8_report.Numbers`), B-074 (`docs/BUGS.md` byte), B-075 (tests) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| `read_diff` could raise a tarfile error | a corrupt fetched copy | `_members` converter (B-072) |
| Duplicate test helpers | `tgz` and a registry mock in two test files | reuse the runner's (module check) |

Checked with no finding: the live s5 context fetches through the default cache and `core/http.py`; `guardian run` writes plans before s5; a private scope is refused before any request; archive names are sanitised into one file name under `raw/fetched/`; archive reads are capped by entries and bytes; package text never supports `benign` or `low` (R7); the approval API reads no agent output (R8 boundary test), so reviews reach the A1 reviewer through the report.

### End-to-end result

`results/21-more-agents/summary.md`: goof run `20261207T121143Z-1232` with agents off; s2, s3, s4 and plans equal to result 20 one by one; with default caps the Inspector would take the four `npm-install-script` packages and the Reviewer the five top major plans.

### git

`git status --porcelain` before the commit: `README.md`, `config/guardian.toml`, `docs/ADDING_A_PACKAGE_TYPE.md`, `docs/BUGS.md`, `docs/CHANGELOG.md`, `docs/CODEMAP.md`, `docs/DESIGN.md`, `docs/PHASES.md`, `docs/verification/phase-6.md`, `guardian/agents/orchestrator.py`, `guardian/agents/prompts/challenger.md`, `guardian/agents/schemas.py`, `guardian/agents/specs.py`, `guardian/cli.py`, `guardian/core/base.py`, `guardian/core/fetch.py`, `guardian/core/models.py`, `guardian/core/report.py`, `guardian/core/safety.py`, `guardian/packages/npm/__init__.py`, `guardian/packages/npm/agent_tools.py`, `guardian/packages/npm/registry.py`, `guardian/steps/s5_investigate.py`, `tests/agents/eval/cases.toml`, `tests/agents/eval/runner.py`, `tests/agents/eval/test_eval.py`, `tests/agents/test_orchestrator.py`, `tests/contract/test_config_sanity.py`, `tests/contract/test_fake_ecosystem.py`, `tests/core/test_safety.py`, `tests/packages/npm/test_npm.py`, `tests/steps/test_invariants.py`, `tests/steps/test_s8_report.py`, `guardian/agents/packages.py`, `guardian/agents/prompts/package_inspector.md`, `guardian/agents/prompts/upgrade_reviewer.md`, `results/21-more-agents/`, `tests/agents/test_inspect_review.py`. `git diff --name-status` shows only those paths; `docs/BUGS.md` is stored with LF from this commit on (B-074). No path outside the workspace changed; `CLAUDE.md` and `.claude/` stay local.

### Hold-out evals (pending)

The done-when "full roster evaluated on the hold-out set" is not yet met: about 40 live calls for four agents (3 runs of 4 hold-out cases each) against a free quota of about 27 calls a day. Each run is logged below with counts, model and date, as in `phase-4-eval-runs.md`.

