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
