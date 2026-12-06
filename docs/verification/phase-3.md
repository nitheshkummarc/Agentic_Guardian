# Phase 3 verification record

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (`tools/tools.lock`). Windows 11, Python 3.11.6. Tests scan with the database snapshot `2026-11-27` (pinned in `tests/conftest.py`); the goof run used `2026-12-06`.

## Module: npm plugin (2026-12-06)

Contents: `guardian/packages/npm/` (`__init__.py`, `detect.py`, `inventory.py`, `signals.py`, `build_files.py`, `leaks.py`, `registry.py`, `reachability.py`, `rules.toml`, `knowledge.md`, `data/popular.txt`); `guardian/core/fetch.py` (new); hooks `signals`, `build_file_signals`, `leaks`, `archive_ref`, `reachability` and the `PluginInventory` return of `inventory` in `core/base.py`; `Ctx.fetch_root`, `Ctx.transport`; models `PluginInventory`, `PluginSignals`, `ArchiveRef`, `Reachability`, `Component.lines`, `Component.bundled`, `Signal.severity`, `Signal.purl`, `Signal.dev`, target `package`, `plugin_errors` on s3 and s4; s2 merges plugin edges and gaps and replaces Syft edges from lockfile packages; s3 calls the build-file, package-signal and leak hooks; s4 calls reachability and scores package signals; the report shows a signal's package; the CLI passes the plugins to s3 and s4. Tests: `tests/packages/npm/test_npm.py`, `tests/core/test_fetch.py`, `tests/steps/test_plugin_steps.py`, `tests/conftest.py` (network and database-download guard), extended npm-app fixture and known answers, re-recorded npm-app tool output. `docs/ADDING_A_PACKAGE_TYPE.md` (new).

### Owner decisions (design v3.9)

| Question | Answer |
|---|---|
| R2 and R3 need the function an advisory names; no source has it for npm (goof: 0 of 317 OSV records) | R0 and R1 only (D61) |
| Source of `data/popular.txt` | `npm-high-impact` 1.13.0, fetched once as data (D62) |
| Integrity check scope | every public-registry entry, cached in `.cache/fetch/` (D63) |
| Weak integrity hash reporting | one signal per lockfile (D64) |
| Owner request during the build: no data leaves the laptop beyond what is needed | privacy rule D63 (only public name@version is sent; own, member, scoped-private, foreign and origin-unknown entries never are); every test blocked from the network and from scanner database downloads |

### Probes before code

| Probe | Result |
|---|---|
| registry.npmjs.org version documents for the fixture packages and `@babel/code-frame` | `dist.integrity` (sha512), `dist.shasum`, `dist.tarball`; maintainer names and e-mails present, dropped from the recorded copies |
| `npm-high-impact` 1.13.0 tarball | sha512 equal to the registry's `dist.integrity`; `lib/top.js` 17,338 unique names |
| goof `package-lock.json` (v2) | 1,274 entries; 416 sha1-only; 326 bundled under `nyc` without integrity; 4 `hasInstallScript`; no links; all `resolved` on registry.npmjs.org |
| OSV API for `lodahs` 1.0.0 (the fixture's typosquat name) | GHSA-hm6q-r2jc-cpqh (CVE-2019-19771) and MAL-2025-25502: a real removed malicious package; Grype reports only the GHSA |

### Known answers (`tests/expected/npm-app.toml`)

| Check | Expected | Actual | Result |
|---|---|---|---|
| direct and dev per component | debug, lodahs, lodash, minimist direct prod; is-number direct dev; ms transitive prod | same | PASS |
| lock lines | 20, 28, 34, 40, 45, 50 | same (`key_lines`) | PASS |
| direct names, two paths | package.json = lockfile root | equal | PASS |
| edges | 6 expected, incl. the dev root edge Syft misses | equal; all `npm` | PASS |
| typosquat | lodahs, line 34 | `npm-typosquat` lodahs vs lodash | PASS |
| install script | lodahs, line 34 | `npm-install-script` | PASS |
| non-registry source | lodahs on registry.example.invalid | `npm-non-registry-source`, not queried | PASS |
| integrity mismatch | ms, line 50 (sha512 differs from the registry) | `npm-integrity-mismatch` (sha512) | PASS |
| weak integrity | is-number (sha1 equal to `dist.shasum`) | one `npm-weak-integrity` for the lockfile | PASS |
| integrity verdicts | match 3, weak 1, mismatch 1, skipped source 1 | same | PASS |
| reachability | R1 debug, lodash (index.js:2, :1); R0 is-number, lodahs, minimist | same; ms absent | PASS |
| advisories | 15, 14 from both scanners, MAL-2025-25502 OSV-only | same | PASS |
| mixed-app Dockerfile line 5 | `npm install` on target container | same | PASS |
| hostile-config `.npmrc` line 2 | one secret, `npm_` prefix, value nowhere | same | PASS |

### Tests

Full suite: 675 passed in 230 s (final run, after the review fixes). New: 39 in `tests/packages/npm/test_npm.py` (28 functions, two parametrised), 7 in `tests/core/test_fetch.py`, 8 in `tests/steps/test_plugin_steps.py`, 2 in `tests/core/test_dbcache.py`.

### Break-to-prove

41 mutations over `core/fetch.py`, the npm plugin files, s2, s3, s4 and the report: 36 failed their test first. The 5 survivors were weak tests: the escaped-quote case in `key_lines`, a name in both dependency maps, a nested copy of a direct name, a popular name with popular neighbours, and a registry answer for another name. Each test was tightened, and all 5 now fail. Added for B-037 (2) and the review fixes (2): all fail. Final: 47 of 47.

### Static checks

`ruff check`: all checks passed. `ruff format --check`: 97 files already formatted. `mypy guardian/ scripts/`: no issues in 46 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Each output vs known answers | table above; goof counts cross-checked in `results/14-npm-plugin/summary.md` |
| Two paths | direct names (manifest vs lockfile root): equal. Edges (Syft vs lockfile) on goof: 1,580 Syft-only edges, root cause Syft joining a name to every version (B-037) |
| Dead and duplicate code | `inventory.lockfile_paths` unused after routing moved to s1: removed. No duplicate bodies, no dynamic dispatch, no missing docstrings |
| Leakage | Gitleaks over history and the files to commit: 1 each, `curl-auth-header` in the B-034 entry of `docs/BUGS.md` (made-up header, B-038), reworded; the committed history keeps the placeholder. Text scan: 0 hits. Recorded registry documents: people fields removed, no e-mail |
| Network in tests | B-036: a step test downloaded a Grype database, and module fixtures an OSV PyPI database; a session-scoped guard now blocks httpx and scanner downloads and pins the snapshot |
| Root cause of every finding | B-035 (`inventory.build()` locations), B-036 (`tests/conftest.py` scope), B-037 (Syft npm edges, `s2_inventory.inventory()`), B-038 (`docs/BUGS.md` text) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| Name sent although origin unknown | a lockfile entry with integrity but no `resolved` (possibly private) was queried | never queried, counted private (D63), test case added |
| Typosquat cost | a v1 lockfile with no package.json leaves every entry direct-unknown: about 1,000 x 17,338 distance calls | popular names bucketed by length |
| Closure over loop variables | the per-entry `add()` helper read `lock` and `comp` late | bound as default arguments |
| Stale Syft edges | the union kept Syft's wrong multi-version edges in report paths | B-037 |

Checked with no finding: registry URLs quote the name and version (no host or path escape, host from config and allow-listed); the `.npmrc` value never leaves `leaks()`; a failed registry query is `integrity_not_checked`, never a match; `core/fetch.py` imports nothing that runs or unpacks.

### End-to-end result

`results/14-npm-plugin/summary.md`, run `20261206T124343Z-b2c7`: 987 components, 1,649 lockfile edges, 0 gaps, 324 vulnerabilities, 9 signals, 333 scored (38 high), 26 R1 and 9 R0 packages, 948 integrity checks with 0 mismatches, every finding with a path.

## Phase 3 done when (DESIGN.md section 12): "direct/dev, lock lines, typosquat, install scripts and integrity mismatch on the npm fixture"

| Check | Expected | Actual | Result |
|---|---|---|---|
| direct/dev | npm-app.toml components | equal (`test_direct_and_dev_equal_known_answers`) | PASS |
| lock lines | npm-app.toml lock_line | equal (`test_lock_lines_equal_known_answers`) | PASS |
| typosquat | lodahs | found (`test_signals_equal_known_answers`) | PASS |
| install scripts | lodahs | found (`test_install_script_signal_names_the_package`) | PASS |
| integrity mismatch | ms | found against the recorded registry document | PASS |
| `test_every_package`, `test_combinations` | run with npm | pass (no longer skipped) | PASS |

## Follow-up after phase 3: typosquat age rule (B-039, D65), 2026-12-06

Owner asked for the open phase 3 items to be decided before phase 4 (DESIGN.md v3.10):

| Item | Decision |
|---|---|
| `npmconf` typosquat false positive (High 73.5) | fixed by the age rule: a lookalike older than every popular name it resembles is noted, not flagged (B-039, D65) |
| npm change rules | stay deferred; built with PR mode (phase 7), the only runs that pass `--base-ref` |
| Placeholder in commit `2c5f428` (B-038) | history kept: never pushed, made-up value, no rewrite |

| Check | Expected | Actual | Result |
|---|---|---|---|
| Probe | `npmconf` older than `npm-conf` | registry `time.created`: `npmconf` 2012-08-15 (isaacs), `npm-conf` 2017-05-23 | PASS |
| New test, 4 cases | older entry not flagged, counted, noted; newer, unknown entry date, unknown popular date flagged | pass | PASS |
| Break-to-prove | every mutation fails a test | 6 of 6 caught (after adding the unknown-popular-date case, which the first run missed) | PASS |
| Privacy (D63) | only the public entry and popular names are queried | test asserts the asked names; goof made 2 extra queries (801 to 803 cached documents) | PASS |
| goof end to end | the `npmconf` signal gone, nothing else changed | run `20261206T140044Z-981f`: 8 signals (9 minus the typosquat), `typosquat_older_name` 1, 332 scored, 37 high (38 minus the typosquat); all other counts equal to result 14 | PASS |
