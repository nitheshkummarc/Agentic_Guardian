# Phase 2a verification record

Phase 2a builds s3 vulnerabilities on the dated database snapshot, s4 `vuln` kind with intel, and s8 report (DESIGN.md section 12). Modules in order: vulnerability scan, prioritise vuln, report.

Tool versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1 (`tools/tools.lock`). Database snapshot `.cache/db/2026-11-27/` (Grype schema v6.1.10 built 2026-11-26T06:22:34Z; OSV zips for Go, Maven, npm, PyPI). Windows 11, Python 3.11.6.

## Module: vulnerability scan (2026-11-27)

Contents: `guardian/core/dbcache.py` (new); `Score` model and `choose_cvss()` (D57, after the owner review); `grype()`, `grype_db_update()`, `osv()`, `OSV_LOCAL_ONLY` in `guardian/core/scanners.py`; `guardian/steps/s3_risks.py` (new); models `Severity`, `Vuln`, `DbVersions`, `ScanRun`, `S3Result`; `identity.match_key()`; `evidence.sha256()` (moved from `s2_inventory.py`, now streamed); `guardian run` runs s3; `scripts/probe_tools.py` uses `OSV_LOCAL_ONLY`; OSV fixture output re-recorded for hostile-config and maven-app. Tests: `tests/core/test_dbcache.py`, `tests/steps/test_db_snapshot.py`, `tests/steps/test_s3_risks.py`, `tests/contract/test_config_sweep.py`, new cases in `tests/core/test_scanners.py` and `tests/core/test_identity.py`, s3 checks in `tests/steps/test_invariants.py`.

### Probes before code

| Question | Command (through `core/proc.py`) | Answer |
|---|---|---|
| Offline scan with an ecosystem database missing | `osv-scanner scan source -r --no-ignore --offline-vulnerabilities --config <ours>` on a one-entry `Cargo.lock` | exit 127, "no offline version of the OSV database is available", stdout `{"results": []}` |
| Does `--download-offline-databases` replace an existing zip? | same with the flag, on a staged copy of the Go zip, unchanged and then altered | unchanged: kept; altered: replaced with the remote's bytes. Never used on a snapshot folder |
| Packages OSV-Scanner reports that the repo does not list | recorded output merged onto the s2 inventory | hostile-config: certifi 2026.7.22, idna, urllib3; maven-app: log4j-api. Gone with `--no-resolve` (B-020) |
| Code execution | go-app stderr | "Skipping call analysis on Go code since Go is not installed" (B-021); gone with `--no-call-analysis all` |
| Version spelling | recorded go-app output | OSV `@0.3.0`, Syft and Grype `@v0.3.0` (B-019) |

### Stage checks (testing.md, s3), all 9 fixtures with the real pinned tools

`uv run pytest tests/steps/test_invariants.py tests/contract/test_config_sweep.py`: 36 passed (run alone; an earlier run was void because a second pytest session cleared the shared `--basetemp`).

| Check | Result |
|---|---|
| every finding cites evidence that exists | yes, `vuln_match` records |
| raw files unchanged after writing | sha256 in each `tool_output` record equals the file |
| database snapshot id recorded | `raw/db_versions.json` equals `S3Result.db`; `dbcache.verify()` accepts it; Grype's own `descriptor.db.status.from` names the recorded source checksum |
| status | ok on all 9 (OSV-Scanner exit 128 "No package sources found" recorded as an ok scan of nothing on python-pyproject-app, unknown-lang, planted-secrets) |

### Known answers

| Check | Expected | Actual | Result |
|---|---|---|---|
| Every expected advisory in `tests/expected/*.toml` is one finding on its component, from both scanners | 8 fixtures (python-pyproject-app has no tool source) | recorded output: all; live run: all | PASS |
| Inventory findings equal the expected advisories grouped by shared ids (two paths) | same purls, same group count | equal on all 8, recorded and live | PASS |
| `flask>=2.0` (B-009) | visible, labelled scanner-chosen, never inventory | 2 findings `version_source = "scanner"`, OSV only, `pkg:pypi/flask@2.0`, location `requirements.txt` | PASS |
| python-pyproject-app | no invented findings for the expected jinja2 advisories | 0 findings; named gap (Python plugin, phase 6) | PASS (gap) |
| hostile-config with its configs in the repo, the working directory, HOME and tool variables | every expected advisory from both scanners, nothing scanner-chosen | all, 0 scanner-chosen | PASS |
| Hand-checked GHSA pages (`tests/expected/ghsa-checked.toml`, 8 advisories over npm-app, python-app, go-app, maven-app), written before their tool output was read (debug GHSA-gxpj after) | severity, chosen CVSS version, score and vector, fix for the installed range, CVE equal the page | all 8 equal, including urllib3 GHSA-gm62-xv2j-4w53 (CVSS 4.0 only, 8.9) and debug GHSA-gxpj-cx7g-858c (3.7, not NVD's 5.3) | PASS |
| Two paths for the publisher's vector | Grype's copy of each GHSA vector equals OSV-Scanner's | equal on npm-app, python-app, go-app, maven-app, mixed-app | PASS |

What the scanner agreement proves: Grype, OSV-Scanner and deps.dev all draw on the GitHub Advisory Database and NVD (docs.deps.dev: "the security advisories from OSV"), so agreement checks matching and parsing; the GHSA rows above are the known answer for the advisories themselves.

### Tests

`uv run pytest`: 364 passed, 1 skipped (`test_every_package`, no plugin folders until phase 3), 333 s, run alone after the last change.

Tests first: the dbcache and scanner code was written slightly ahead of their tests in this module. Every new test was then proven able to fail by break-to-prove below; four could not, and were replaced (B-023).

### Break-to-prove

48 mutations over `dbcache.py`, `scanners.py`, `identity.py`, `s3_risks.py`, `cli.py`, run with `.claude/tools/mutate_run.py`, one at a time. First pass: 41 of 45 failed their test; 4 survived (GHSA naming rank, Grype fix preference, Grype severity, highest CVSS), logged as B-023. After the new tests: all 7 re-run mutations, including one removing the B-022 fix, fail. After the owner review (B-024, D57): 11 more mutations of `choose_cvss()` and the score parsers; 3 survived (no 4.0 versus 2.0 case, a CNA test vector that sorted after NVD's, no check of OSV versions; B-023 second round), tests tightened, all 3 fail. Final: 62 of 62 mutations fail their test.

### Static checks

`uv run ruff check`: passed. `uv run ruff format --check`: 82 files already formatted. `uv run mypy guardian/ scripts/`: no issues in 28 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | tables above; goof cross-checked against both raw outputs (result 09) |
| Dead code, duplicate bodies, dynamic dispatch, docstrings (`.claude/tools/module_check.py`) | none; one duplicate test stub in `test_scanners.py` found and merged |
| Leakage | Gitleaks with our config: 0 over history, 0 over the 193 files to commit; text scan for local path parts, account names and private terms: 0 hits |
| Root cause of every finding | B-019 to B-025 in `docs/BUGS.md`, each with file and function |

### Review (ponytail-review checklist on the diff)

`.claude/skills/ponytail-review/SKILL.md` applied by hand (the skill is not loaded as a command in this session): correct, safe, holds at one-user CLI load, tested, fast, lean.

| Finding | Case | Fix |
|---|---|---|
| Prune ignored `runs/` when a run lived elsewhere | a run in a temp runs folder creating a snapshot would delete snapshots that runs in `runs/` reference | `prune()` takes several runs folders; `current()` always adds `workspace.RUNS`; test with two folders |
| A failed `grype db update` left a partial `grype/` folder | gigabytes left behind on a dropped connection | removed on failure; test writes half a database and fails |
| OSV GIT-range commit hashes as fix versions | requests GHSA-j8r2-6x86-q33q `fixed_in` included `74ea7cf7...` | B-022 |
| CVSS from different tools may be different CVSS versions | debug GHSA-gxpj-cx7g-858c: 5.3 is NVD's CVSS 3.0, 3.7 is GHSA's CVSS 3.1 | first kept as the highest score; replaced after the owner review (below) |

### Owner review (2026-11-27, REVIEW_DECISIONS R3-1 to R3-6, design v3.6)

| Point | Done |
|---|---|
| deps.dev and npm audit not independent | docs.deps.dev confirms OSV as its advisory source; GHSA lists NVD, npm advisories, PyPA, Go vulncheck, RustSec as sources; npm audit's docs did not load (unconfirmed). No deps.dev cross-check; scanner agreement named a matching and parsing check (section 11) |
| Highest CVSS is a bad rule | `Score` {tool, source, version, vector, score} for every score; D57 publisher-first choice (B-024). goof: 89 of 315 findings get a lower score than under the old rule |
| Circular expected answers | `tests/expected/ghsa-checked.toml`, 8 GHSA pages (B-025) |
| No-CVSS advisories; unknown lowers confidence | Task 3 text; tests with s4 (CLAUDE.md next step) |
| Scanner-chosen version is possible, never confirmed | s3 label tested; s4 test planned with s4 |
| Document the OSV flags | design rule 9, section 9, D58; CHANGELOG v3.6 |

### End-to-end result

`results/09-vulnerability-scan/summary.md`: run `20261127T075400Z-5590`, goof s1 to s3 ok, 315 findings, 227 advisories, all from both scanners, CVSS chosen by D57, snapshot `2026-11-27` verified.

### git

`git status --porcelain` before the commit:

```
M  README.md
M  docs/BUGS.md
M  docs/CHANGELOG.md
M  docs/CODEMAP.md
M  docs/DESIGN.md
M  docs/PHASES.md
M  docs/REVIEW_DECISIONS.md
M  docs/SAFETY.md
A  docs/verification/phase-2a.md
M  guardian/cli.py
A  guardian/core/dbcache.py
M  guardian/core/evidence.py
M  guardian/core/identity.py
M  guardian/core/models.py
M  guardian/core/scanners.py
M  guardian/steps/s2_inventory.py
A  guardian/steps/s3_risks.py
A  results/09-vulnerability-scan/summary.md
M  scripts/probe_tools.py
A  tests/contract/test_config_sweep.py
A  tests/core/test_dbcache.py
M  tests/core/test_identity.py
M  tests/core/test_scanners.py
A  tests/expected/ghsa-checked.toml
M  tests/fixtures/tool-output/osv-scanner-2.7.1/hostile-config.osv.json
M  tests/fixtures/tool-output/osv-scanner-2.7.1/maven-app.osv.json
M  tests/fixtures/tool-output/probe.json
A  tests/steps/test_db_snapshot.py
M  tests/steps/test_invariants.py
M  tests/steps/test_s2_inventory.py
A  tests/steps/test_s3_risks.py
```

No path outside the workspace changed.

## Module: prioritise vuln (2026-11-27)

Contents: `guardian/core/intel.py` (new: CISA KEV and FIRST EPSS through `core/http.py`, dated cache `.cache/intel/<date>/`); `guardian/steps/s4_prioritise.py` (new: kind `vuln`); models `Grade`, `Band`, `Reach`, `Factor`, `Priority`, `IntelSource`, `S4Result`; `workspace.write_atomic()` (shared by `Run.write_json` and the intel cache); `guardian run` runs s4; config tables `[score.kinds.vuln.label_severity]`, `[score.kinds.vuln.reachability]`, `[score.kinds.vuln.exposure]`. Tests: `tests/core/test_intel.py`, `tests/steps/test_s4_prioritise.py`, `tests/steps/test_band_calibration.py` (vuln cases), s4 checks in `tests/steps/test_invariants.py`. Fixtures: `tests/fixtures/intel/kev.json.gz` (the real KEV feed, gzip of the exact bytes; sha256 of the feed `a76360009e4a6579...`), `tests/fixtures/intel/epss.json` (the real EPSS API response for the 46 fixture CVEs plus CVE-2020-11023 and CVE-2099-0001). Known answers: `tests/expected/intel-checked.toml`.

### Owner decisions (design v3.7)

Asked before the code because DESIGN.md left the values open; then, after the owner compared the build with the "Guardian Explained" page, reachability levels.

| Question | Answer | Where |
|---|---|---|
| Vuln exposure values | dev 0.3, production 0.8, production and internet-facing 1.0 | Task 3, section 10 |
| Severity from the label (no CVSS) | midpoint of the CVSS 3.1 range: critical 0.95, high 0.8, medium 0.55, low 0.2 | Task 3, section 10 |
| Confidence shown | weight of factors not graded unknown (0 to 100) | Task 3, D59 |
| Scanner-chosen version (R3-5) | version-dependent factors capped at inferred and left out of confidence; finding unconfirmed | Task 3, D59 |
| Reachability levels | R1 imported 0.5, R2 advisory function used 0.8, R3 called in a request handler with user input 1.0; R0 0.1 only for a direct dependency, never for KEV; transitive with no import keeps the prior | Task 3, section 10, D12, D13 |
| Build source reading (npm reachability) now? | no: keep the phase order; it comes with the npm plugin in phase 3 | `docs/PHASES.md` Deferred |

Interpretations recorded without a question: EPSS is the highest across a finding's CVEs (they describe the same advisory); band `info` below `low`; EPSS graded verified (the published value), KEV 1.0 verified; no fixed version listed is fix availability 0.0, heuristic.

### Probes before code

| Question | How | Answer |
|---|---|---|
| KEV feed shape | `core/http.py` GET of the JSON feed | 1,898,186 bytes; `catalogVersion` 2026.11.25, `count` 1805 = entries; fields per entry in `docs/SAFETY.md` |
| EPSS API shape | `core/http.py` GET with 6 CVEs, one made up | `status` OK, `limit` 100, values as strings; the unknown CVE is left out of `data` |
| Does Grype carry KEV and EPSS? | goof `raw/grype.json` | yes: `knownExploited` and `epss` per record (EPSS dated 2026-11-25); used as the second path |

A first probe hung for minutes: the shell command had a stray `cat >` waiting on stdin (operator error, not the tool); curl and plain httpx fetched the feed in about 2 s.

### Known answers (read before the intel code ran)

| Source | Read | Result in code |
|---|---|---|
| KEV CSV on cisa.gov (separate download, grep) and the CISA alert of 2023-05-01 | CVE-2021-44228 added 2021-12-10, CVE-2021-45046 added 2023-05-01, CVE-2020-11023 added 2025-01-23, all listed; CVE-2019-10744, CVE-2021-23337, CVE-2020-8203 not listed. The catalog search page ignores its filter (not usable) | `test_parse_kev_matches_the_hand_checked_catalog`: PASS |
| FIRST EPSS API read separately | CVE-2021-44228 0.99999, CVE-2021-45046 0.99977, CVE-2021-23337 0.20608, CVE-2020-8203 0.05213, CVE-2019-10744 0.05006, all dated 2026-11-26 | `test_parse_epss_matches_the_hand_checked_scores`: PASS; goof run: the 3 present are equal |
| Grype 0.122.1 `knownExploited` (two paths) | maven-app: CVE-2021-44228, CVE-2021-45046; goof: CVE-2020-11023; other fixtures none | `test_kev_findings_equal_greps_own_known_exploited_list` on 8 fixtures: PASS; goof: equal |

### Owner requirements (R3-4, R3-5)

| Requirement | Test | Result |
|---|---|---|
| No CVSS: severity from the label, heuristic | `test_no_cvss_takes_the_label_graded_heuristic` (4 labels), `test_no_cvss_no_cve_advisory_is_scored_with_lower_confidence` | PASS; goof: 11 findings, all heuristic |
| No CVE: exploitability unknown (prior), never 0 | `test_no_cve_means_exploitability_unknown_never_zero`, `test_unavailable_intel_is_unknown_never_zero`, `test_cve_without_an_epss_score_is_unknown` | PASS; goof: 22 no-CVE findings at 0.4 unknown |
| Every unknown lowers the confidence shown | `test_every_unknown_lowers_the_confidence_shown` (each of 4 factors lowers it by exactly its weight) | PASS; goof: 65 or 40 |
| Scanner-chosen version never scores or reads as confirmed | `test_scanner_chosen_version_never_scores_or_reads_as_confirmed` | PASS (`confirmed` false, grades inferred, out of confidence) |
| Use `Vuln.cvss` (D57), keep `Vuln.scores` | `test_severity_is_the_chosen_cvss_score_graded_verified` | PASS |

### Band calibration (DESIGN.md section 11, vuln cases)

| Case | Expected | Actual |
|---|---|---|
| Reachable (R1) KEV vulnerability, low label, no fix, dev-only | Critical | raw 55.5, floor 85: critical, PASS |
| Dev-only vulnerability with real EPSS 0.00223 (CVE-2026-25645), CVSS 10, R3, fixable | at most Medium | 64.6: medium, PASS |

### Stage checks (s4, all 9 fixtures, live s3 on the cached snapshot, intel from the recorded feeds)

`test_s4_invariants`: one priority per s3 finding; every score in 0..100 and in the band its thresholds give; each priority's weights sum to 100; every cited evidence id exists in the run; `raw/intel/` files match their recorded sha256; status ok. PASS on 9 of 9.

### Tests

`uv run pytest`: 467 passed, 1 skipped (`test_every_package`, no plugin folders until phase 3), 354 s, run alone after the last change. New: 13 in `tests/core/test_intel.py`, 2 in `tests/steps/test_band_calibration.py`, the rest of the new cases in `tests/steps/test_s4_prioritise.py` and 9 s4 stage checks. Tests were written first from DESIGN.md and failed on the missing modules before the code existed; the R0 to R3 tests failed on the missing `reach` argument before that change.

### Break-to-prove

58 mutations over `intel.py`, `s4_prioritise.py` and `cli.py`, one at a time with `.claude/tools/mutate_run.py`. First pass: 45 of 48 failed their test; 3 survived (EPSS asked for only the first CVE, EPSS status check, cache file on an empty list), all weak tests, logged as B-026 and tightened. Review fix B-027 and the counts recount: 4 more, all fail. After the R0 to R3 change: 8 mutations of the level logic plus every earlier mutation whose code was unchanged (4 replaced): 57 of 58 failed; the survivor was the `ids[:1]` mutation pointed at the KEV test, which cannot see EPSS lookups, and it fails `test_intel_is_kept_in_the_run_with_evidence` (B-026). Final: 58 of 58 behaviours fail a test when broken.

### Static checks

`uv run ruff check guardian tests scripts`: passed. `uv run ruff format --check`: 67 files already formatted. `uv run mypy guardian/`: no issues in 28 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | goof `steps/s4.json` and `raw/intel/` checked by an independent script (`results/10-prioritise-vuln/raw/check.txt`): 315 scores and bands recomputed from the factors and config, 0 mismatches; KEV two paths equal; EPSS 213 of 213 CVEs asked, 3 hand-checked equal, Grype's day-older copy within 0.0028; s3 equal to result 09 |
| Dead code, duplicate bodies, dynamic dispatch, docstrings (`.claude/tools/module_check.py`) | none; one same-purpose helper found by hand (atomic write in `intel.py` and `Run.write_json`), merged into `workspace.write_atomic()` |
| Leakage | Gitleaks with our config: 0 over history, 0 over the 202 files to commit; text scan: 0 hits |
| Root cause of every finding | B-026 (weak tests in `test_intel.py`, `test_s4_prioritise.py`), B-027 (`s4_prioritise.cves()`) |

### Review (ponytail-review checklist on the diff)

`.claude/skills/ponytail-review/SKILL.md` applied by hand. Load assumed: one person running the CLI.

| Finding | Case | Fix |
|---|---|---|
| Advisory ids steered the EPSS URL | an alias `CVE-1&limit=1` adds a query parameter | `cves()` matches `CVE-\d{4}-\d{4,}` only (B-027) |
| Three counts read from factor text with no independent test | a reworded basis would silently change `epss_scored`, `no_cve`, `label_severity` | `test_counts_match_the_priorities` recounts them from the s3 findings |
| Same-purpose helper | `intel._write` copied `Run.write_json`'s temp-and-rename | `workspace.write_atomic()` |
| Intel day folders grow by about 2 MB a day | nothing prunes `.cache/intel/` | `shortcut:` comment in `intel.kev()`, listed in `docs/PHASES.md` Deferred |

### End-to-end result

`results/10-prioritise-vuln/summary.md`: run `20261127T092728Z-d9d0`, 315 findings scored (0 critical, 9 high, 297 medium, 9 low), 1 KEV (jquery 2.2.4, CVE-2020-11023), confidence 65 for 292 and 40 for 23. Reachability and exposure are unknown for every finding until the npm plugin (phase 3).

## Module: report (2026-11-27)

Contents: `guardian/core/report.py` (new: `build()` collects the step files into `Report`, `render()` writes self-contained HTML, `write()`); `guardian/steps/s8_report.py` (new); models `EvidenceRef`, `Finding`, `StepLine`, `Report`, `S8Result`; `guardian run` ends with s8 every time. Tests: `tests/steps/test_s8_report.py`, s8 checks in `tests/steps/test_invariants.py`, CLI tests in `test_s3_risks.py` and `test_s4_prioritise.py` (s8 runs after an s4 that is not ok).

How "every number equals steps/*.json" is checked: each number the HTML shows from a step file sits in an element with a `data-k` key (`count.s3.vulns`, `f.V0001.score`, `f.V0001.factor.severity`, `f.V0001.cvss.0`, ...). The test parses the HTML, resolves each key straight from `steps/*.json` (never through `report.json`) and compares.

### Tests

`uv run pytest`: 510 passed, 1 skipped (`test_every_package`, no plugin folders until phase 3), 547 s, run alone after the last change. The s8 tests were written first and failed on the missing `s8_report` module.

| Promise | Test | Result |
|---|---|---|
| Every keyed number in report.html equals steps/*.json, all 9 fixtures (recorded output) | `test_every_number_in_report_html_equals_the_steps` | PASS |
| Same, on the live pipeline for all 9 fixtures | `test_s8_invariants` | PASS |
| report.json embeds s3 findings and s4 priorities unchanged, in s4 order | `test_report_json_holds_the_step_facts_unchanged` | PASS |
| Every CVSS score shown, chosen one marked | `test_every_cvss_score_is_shown_and_the_chosen_one_marked` | PASS |
| Each factor with value, grade, basis; band in words | `test_each_factor_shows_value_grade_and_basis` | PASS |
| Path from the lockfile edges (npm-app known answers); path note | `test_dependency_path_matches_the_lockfile_edges` | PASS |
| Scanner-chosen version reads as not confirmed, path unknown (R3-5) | `test_scanner_chosen_version_reads_as_not_confirmed_with_unknown_path` | PASS |
| Evidence ids link to their raw files | `test_evidence_ids_link_to_the_raw_output` | PASS |
| Self-contained, no em dash in our copy, no purple | `test_report_is_self_contained` | PASS |
| Advisory markup escaped (design rule 7) | `test_advisory_text_is_escaped` | PASS |
| s8 always runs: missing s3 and s4 shown as not run; s3 without s4 shown as not scored | `test_missing_steps_still_give_a_report`, `test_s4_missing_keeps_findings_unscored` | PASS |
| Audit chain intact, or the broken line after tampering | `test_audit_chain_check_is_reported` | PASS |
| Floored score and raw score both shown | `test_override_shows_the_final_score_and_the_raw_one` | PASS |
| Missing evidence record named, not fatal | `test_missing_evidence_record_is_named_not_fatal` | PASS |
| Unknown reachability counted from the data | `test_unknown_factors_are_flagged_in_words` | PASS |

### Break-to-prove

27 mutations over `report.py`, `s8_report.py` and `cli.py`: 24 of 27 failed their test on the first run; 3 survived (scanner-version warning, score versus raw score, unknown-reachability count), weak tests logged as B-029 and tightened; all 3 now fail. Final: 27 of 27.

### Static checks

`uv run ruff check guardian tests scripts`: passed. `uv run ruff format --check`: 70 files already formatted. `uv run mypy guardian/`: no issues in 30 source files.

### Full module check (workflow 7b)

| Item | Result |
|---|---|
| Outputs vs known answers | goof `report.html` (`results/11-report/raw/check.txt`): 3,773 keyed numbers, 0 mismatches against `steps/*.json`; 315 sections in s4 order; 1,564 CVSS rows = scores stored, 304 marked chosen = findings with a chosen CVSS; 652 evidence records cited, 0 missing; audit chain intact; no outside requests |
| Dependency paths opened against goof's `package.json` | 121 of 315 paths start at a package with no parent edge in Syft's graph (devDependencies snyk, nodemon, browserify; orphans uglify-js, kerberos): B-028, named in the report, edges deferred to the npm plugin |
| Copy rules | 1 em dash, inside the js-yaml advisory summary (quoted data, kept verbatim); none in our copy (fixture test) |
| Dead code, duplicate bodies, dynamic dispatch, docstrings | none; three `HTMLParser` hook methods in the test are called by the parser (false positives) |
| Leakage | Gitleaks with our config: 0 over history, 0 over the 205 files to commit; text scan: 0 hits |
| Root cause of every finding | B-028 (`report.paths()` and Syft's edges), B-029 (weak tests in `test_s8_report.py`) |

### Review (ponytail-review checklist on the diff)

| Finding | Case | Fix |
|---|---|---|
| Evidence records typed `Any` | a wrong record shape would pass mypy | typed `dict[str, EvidenceRef]` |
| Scanner-version warning tied to s4 | with s4 missing, a scanner-chosen finding showed no warning | the warning comes from `version_source` alone |
| Overview scores not keyed | the findings table showed numbers the s8 check did not cover | keyed `o.<id>.score` |

Checked with no finding: all advisory and tool text goes through `html.escape`; links are the advisory's public page or a run-relative raw file; one breadth-first search over the edges per report (3,213 edges on goof).

### End-to-end result

`results/11-report/summary.md`: run `20261127T094735Z-3e06`, `report.html` 1.3 MB with 315 findings, every number equal to the step files.

## Phase 2a done when (DESIGN.md section 12): "vulnerabilities and scores for every fixture; report renders"

Command: `uv run pytest` (510 passed, 1 skipped), which runs s1, s2, s3 (live, on snapshot `2026-11-27`), s4 (recorded KEV and EPSS) and s8 on every fixture in `tests/steps/test_invariants.py`. Per-fixture output read from the test's run folders:

| Fixture | s3 | Findings | s4 | Scored | Bands c/h/m/l/i | KEV | report.html |
|---|---|---|---|---|---|---|---|
| npm-app | ok | 13 | ok | 13 | 0/0/13/0/0 | 0 | renders, 60,404 bytes |
| python-app | ok | 20 | ok | 20 | 0/0/20/0/0 | 0 | renders, 94,556 bytes |
| python-pyproject-app | ok | 0 | ok | 0 | 0/0/0/0/0 | 0 | renders, 6,279 bytes |
| go-app | ok | 5 | ok | 5 | 0/0/5/0/0 | 0 | renders, 26,161 bytes |
| mixed-app | ok | 22 | ok | 22 | 0/0/22/0/0 | 0 | renders, 104,234 bytes |
| maven-app | ok | 8 | ok | 8 | 0/4/4/0/0 | 2 (CVE-2021-44228, CVE-2021-45046) | renders, 41,939 bytes |
| unknown-lang | ok | 0 | ok | 0 | 0/0/0/0/0 | 0 | renders, 6,271 bytes |
| planted-secrets | ok | 0 | ok | 0 | 0/0/0/0/0 | 0 | renders, 6,274 bytes |
| hostile-config | ok | 14 | ok | 14 | 0/0/14/0/0 | 0 | renders, 65,000 bytes |

| Check | Expected | Actual | Result |
|---|---|---|---|
| Vulnerabilities for every fixture | every expected advisory in `tests/expected/*.toml` found, from both scanners | `test_s3_live_findings_match_known_answers`: all 8 fixtures with a tool source; python-pyproject-app 0 (named gap, Python plugin in phase 6); unknown-lang and planted-secrets list no vulnerable package | PASS |
| Scores for every fixture | one score per finding, 0..100, band from the thresholds, weights summing to 100, evidence existing | `test_s4_invariants`: 9 of 9 | PASS |
| Band calibration (vuln cases) | reachable KEV Critical; dev-only low-EPSS at most Medium | `tests/steps/test_band_calibration.py`: both | PASS |
| Report renders | report.html and report.json on every fixture; every number equal to steps/*.json | `test_s8_invariants`: 9 of 9 | PASS |
| End to end on the test target | s1 to s8 ok on goof | results 09, 10, 11 | PASS |

Phase 2a is done. Open items carried forward (`docs/PHASES.md` Deferred): reachability and exposure use priors until the npm plugin; report paths for dev-only and orphan packages start at those packages (B-028); intel cache folders are not pruned.
