# Bugs

Every bug, failed check and wrong assumption found while building Supply Guardian: how it was found, what caused it, how it was fixed and how it is kept from coming back. An entry is written when the bug is found (status `open`) and completed when it is fixed.

IDs are `B-001`, `B-002`, ... in order found. Newest at the bottom. Entries are never deleted; a bug that turns out not to be one is closed as `not a bug` with the reason.

## Template

```
## B-000: <one-line symptom>

- Status: open | fixed (YYYY-MM-DD) | not a bug | won't fix (reason)
- Found: YYYY-MM-DD, phase <n>, module <name>
- Found by: <test name | stage invariant | tool probe | break-to-prove | ponytail-review | static check | manual run>
- Symptom: <the exact failing line, error message or wrong value; expected vs actual>
- Root cause: <why it happened, naming the file and function>
- Fix: <what changed, with file paths>
- Why this fix: <why the root cause is fixed here and not elsewhere; alternatives rejected>
- Regression test: <test name; it fails without the fix and passes with it>
- Prevention: <rule, check or doc change that stops this class of bug>
```

## Summary

| ID | Status | Phase | Module | Symptom |
|---|---|---|---|---|
| B-001 | fixed | 0 | tools | GitHub release downloads always redirect to another host, which the design forbade |
| B-002 | fixed | 0 | tools | A non-numeric Content-Length crashed `core/http.py` with ValueError |
| B-003 | fixed | 0 | tools | A failed scratch-dir cleanup could replace a subprocess result with an exception |
| B-004 | fixed | 0 | doctor | Permission-denied test passed even with the permission branch removed |
| B-005 | fixed | 0 | fixtures | Rebuilding over a built fixture failed on Windows: read-only git objects |
| B-006 | fixed | 0 | fixtures | The planted-secrets `.env` fixture file was git-ignored and left out of the module commit |
| B-007 | fixed | 0 | tool probe | OSV-Scanner skips `.gitignore`-matched files, so a repo can hide its own lockfile |
| B-008 | fixed | 0 | tool probe | `probe_tools.py` with no arguments exited at argument parsing and ran nothing |
| B-009 | fixed | 0 | tool probe | OSV-Scanner reports a lower-bound version for an unpinned requirement as if installed |
| B-010 | fixed | 0 | tool probe | Advisory test passed with a wrong advisory id because it accepted any CVE alias match |
| B-011 | fixed | 0 | tool probe | Probe saved a made-up `{}` as OSV-Scanner output when the tool wrote nothing |
| B-012 | fixed | 0 | tool probe | A local path leaked into `probe.json`: OSV-Scanner prints paths without the drive letter |
| B-013 | fixed | 1 | core foundation | Symlink protection applied only to the clone, not to the later checkout of a ref |
| B-014 | fixed | 1 | core foundation | Two tests could not fail: the symlink test on Windows and the bad-purl test |
| B-015 | fixed | 1 | s1 intake | Four s1 behaviours had no failing test (.git walked, history note, zip commit, run.json status) |
| B-016 | fixed | 1 | s2 inventory | Different GitHub Actions in one repo merged into one component: purl subpath dropped |
| B-017 | fixed | 1 | s2 inventory | Nothing tested that the Syft wrapper refuses to overwrite raw output |
| B-018 | fixed | 1 | contract tests | A plugin for an ecosystem Syft does not know was never asked for its inventory |
| B-019 | fixed | 2a | vulnerability scan | OSV-Scanner and Syft write Go versions differently, so a purl join marks real findings as scanner-chosen |
| B-020 | fixed | 2a | vulnerability scan | OSV-Scanner resolves transitive dependencies over the network despite `--offline-vulnerabilities` |
| B-021 | fixed | 2a | vulnerability scan | OSV-Scanner runs Go call analysis by default, which would run the Go toolchain on the analysed repo |
| B-022 | fixed | 2a | vulnerability scan | OSV fixed versions included git commit hashes from GIT ranges |
| B-023 | fixed | 2a | vulnerability scan | Four s3 tests could not fail: the advisories they used had tools agreeing |
| B-024 | fixed | 2a | vulnerability scan | The finding's CVSS was the highest score any tool gave: biased upward, CVSS versions mixed |
| B-025 | fixed | 2a | vulnerability scan | Advisory known answers came from osv.dev, OSV-Scanner's own data, so agreeing with them proved nothing |
| B-026 | fixed | 2a | prioritise vuln | Three intel tests could not fail on the behaviour they named |
| B-027 | fixed | 2a | prioritise vuln | Any advisory alias starting with `CVE-` went into the EPSS query string |
| B-028 | fixed (gap named) | 2a | report | Dependency paths assumed every graph root is the app |
| B-029 | fixed | 2a | report | Three report tests could not fail on the behaviour they named |
| B-030 | fixed | 2b | leaks | Six leaks tests could not fail on the behaviour they named |
| B-031 | fixed | 2b | leaks | DESIGN assumed a history cap still covers HEAD and that Gitleaks decoding is off |
| B-032 | fixed | 2b | leaks | The s4 stage check still expected one priority per vulnerability only |
| B-033 | fixed | 2b | signals | The digest check for base images could not be told apart from the tag parser |
| B-034 | fixed | 2b | signals | A made-up credential in a test tripped the repo's own leak scan |
| B-035 | fixed | 3 | npm plugin | package.json routed to the npm plugin was reported as a coverage gap |
| B-036 | fixed | 3 | npm plugin | A step test downloaded a 3.5 GB Grype database: tests blocked httpx only |
| B-037 | fixed | 3 | npm plugin | Syft links a dependency name to every installed version: 1,580 goof edges the lockfile does not support |
| B-038 | fixed | 3 | npm plugin | The B-034 entry quoted its made-up header, so the leak scan flagged BUGS.md |
| B-039 | fixed | 3 | npm plugin | goof's `npmconf` flagged High as a typosquat of `npm-conf`, a package five years younger |
| B-040 | fixed | 4 | agent harness | `find_call_sites` hid a call on the same line as the import |
| B-041 | fixed | 4 | agent harness | A second record for the same finding and agent raised FileExistsError out of `run_agent` |
| B-042 | fixed | 4 | agent harness | Agent audit events named their type under `type`, every other event under `event` |
| B-043 | fixed | 4 | agent harness | Three agent tests passed with the code they cover broken |
| B-044 | fixed | 4 | agent harness | The report heading read "AI opinion: AI opinion: affected yes" |
| B-045 | fixed | 4 | triage agents | Two eval tests passed with challenger cases missing their triage and extra files |
| B-046 | fixed | 4 | triage agents | A rate-limit answer (HTTP 429) failed the agent at once |
| B-047 | fixed | 4 | triage agents | The pinned model `llama-3.3-70b-versatile` no longer exists on Groq |
| B-048 | fixed | 4 | triage agents | Groq's 400 `tool_use_failed` (a tool call the model wrote badly) failed the agent |
| B-049 | fixed | 4 | triage agents | An agent that kept calling tools never answered: all 3 runs of H07 ended `budget` |
| B-050 | fixed | 4 | triage agents | The record lacked the model's final answer text |
| B-051 | fixed | 4 | triage agents | Correct quotes were dropped for a line-number prefix or typographic marks |
| B-052 | fixed | 4 | tests | A second pytest session deleted the first one's temp files |
| B-053 | fixed | 4 | agent harness | Two CLI tests stubbed default_model with its old signature |
| B-054 | fixed | 5 | remediation | A safe direct dependency's spec was rewritten (goof `mongodb ^3.5.9` to `^3.1.13`) because a nested copy was vulnerable |
| B-055 | fixed | 5 | remediation | Two CLI tests ran the real plans step on a stub run folder |
| B-056 | fixed | 5 | remediation | Two plan mutations survived: no test had a plugin return edits with a manual reason; one mutation was mapped to a test that could not see it |
| B-057 | fixed | 5 | remediation | npm versions sorted a prerelease above its release, so a plan could pick `1.1.6-alpha.6` where `1.1.6` was needed |
| B-058 | fixed | 5 | remediation | Review: a history-only secret's plan said to delete it from a file; a one-line package.json was re-indented by json_set |
| B-059 | fixed | 5 | approval API | The only-HTTP-approves scan missed a write whose file name sits in the receiver: `(run.root / APPROVALS).write_text(x)` |
| B-060 | fixed | 5 | approval API | Five gate mutations survived: id checks, approval hash match, same-package conflict, build_set's conflict guard |
| B-061 | fixed | 5 | approval API | The API's Host allow-list accepted `testserver`, a name only the test client needs |
| B-062 | fixed | 5 | sandbox | Two sandbox mutations survived: a rejected A2 set was never tested; a node_modules skip in move_npmrc had no case |
| B-063 | fixed | 5 | sandbox | s6 rescan reported "no scanner ran" when the run folder was given as a relative path |
| B-064 | fixed | 5 | sandbox | A second s6 run on a set crashed (FileExistsError) when the first wrote no install log |
| B-065 | fixed | 6 | python plugin | `grype_records` assumed `locations` is a list; Grype on a purl list writes null |
| B-066 | won't fix | 6 | python plugin | `probe_tools.scrub` misses an 8.3 short path given as the fixture root |
| B-067 | fixed | 6 | python plugin | `inventory.build` dropped a Syft component sharing a PEP 503 name and version with another |
| B-068 | fixed | 6 | python plugin | routing test never checked a file under `.venv/` alone |
| B-069 | fixed | 6 | python plugin | OSV database move into the snapshot crashed the run on a brief Windows lock |
| B-070 | fixed | 6 | python plugin | `vendored` test passed when the file name itself was checked against vendor_dirs |
| B-071 | fixed | 6 | more agents | Archive reading placed in `core/fetch.py`, which must never unpack anything |
| B-072 | fixed | 6 | more agents | `read_diff` on an unreadable archive raised a tarfile error instead of a refusal |
| B-073 | fixed | 6 | more agents | s8 number check joined the text of a key shown twice ("3" + "3" read as 33) |
| B-074 | fixed | 6 | more agents | BUGS.md held a raw carriage return inside a path, so git stored it as binary-like text with CRLF |
| B-075 | fixed | 6 | more agents | Five new-agent tests passed with the code they cover broken |
| B-076 | fixed | 6 | more agents | Groq 400 `tool_use_failed` twice on the answer turn: 5 of 12 Package Inspector hold-out runs, PH04 3 of 3 |
| B-077 | fixed | 7 | run API | Agent calls streamed after run_finished |
| B-078 | fixed | 7 | run API | CLI tests stubbed the step modules in cli.py after the order moved to sequence.py |
| B-079 | fixed | 7 | frontend | Runs from before events.jsonl showed no counts |
| B-080 | fixed | 7 | frontend | Pages overflowed at 360px and the top bar filled short pages |
| B-081 | fixed | 7 | run API | Preflight listed model sends when every agent cap was 0 |
| B-082 | fixed | 7 | frontend | A step recorded not_run showed "needs a look" on the run line |
| B-083 | fixed | 7 | frontend | The inventory tree rendered every level inside closed disclosures |
| B-084 | fixed | 7 | run API | A step rerun after the run kept its old status in the run summary |
| B-085 | fixed | 7 | frontend | The plans list stopped at 120 plans without saying so |
| B-086 | fixed | 7 | run API | Two run API tests passed with their checks removed |
| B-087 | fixed | 7 | frontend | The next-action link on the run page had no focus ring |
| B-088 | fixed | 7 | frontend | Inventory tree rows, the skip link and the narrowest filter button were under 44px |
| B-089 | fixed | 7 | frontend | Keyboard focus fell to the page body after a decision at Gate A1 |
| B-090 | fixed | 5 | sandbox | Relock notes named the repository root as "." (".: Docker not installed") |
| B-091 | fixed | 7 | frontend | The run line clipped its last label at 1440px and hid the current station at 360px |

## Entries

## B-001: GitHub release downloads always redirect to another host, which the design forbade

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tools
- Found by: tool probe (`curl -sI` on a pinned release asset URL)
- Symptom: `https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_SHA256SUMS` answers `302 Found` with `Location: https://release-assets.githubusercontent.com/...`. DESIGN.md section 9 said `core/http.py` follows no cross-host redirects, so `scripts/setup_tools.py` could not download any pinned tool.
- Root cause: wrong assumption in the design (v3.4): GitHub serves every release asset through a signed redirect to its asset host.
- Fix: owner decision D55 (DESIGN.md v3.5): `core/http.py` refuses cross-host redirects by default and follows one only when the caller's redirect map names that exact origin and target pair. `scripts/setup_tools.py` passes `{"github.com": "release-assets.githubusercontent.com"}`; every binary is still checked against its SHA-256 in `tools/tools.lock`.
- Why this fix: keeps one HTTP layer for all code and keeps the strict default; the hash, not the host, is the integrity check. Rejected: plain urllib in the setup script (a second HTTP path), two explicit requests (same effect, hidden).
- Regression test: `tests/core/test_http.py::test_refuses_cross_host_redirect_by_default`, `test_follows_redirect_listed_in_map`, `test_redirect_map_does_not_allow_other_targets`; real run of `scripts/setup_tools.py` installs all four tools (docs/verification/phase-0.md).
- Prevention: probe the real download path before trusting a design rule about it (workflow.md step 2).

## B-002: A non-numeric Content-Length crashed core/http.py with ValueError

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tools
- Found by: ponytail-review
- Symptom: a response with `Content-Length: abc` raised `ValueError: invalid literal for int()` instead of `HttpError`, so a caller catching `HttpError` crashed.
- Root cause: `guardian/core/http.py` `_open()` called `int()` on the header without checking it.
- Fix: a header that is not all digits is refused with `HttpError` (`guardian/core/http.py`).
- Why this fix: a server's headers are untrusted input; refusing is the same outcome as a size-cap breach.
- Regression test: `tests/core/test_http.py::test_bad_content_length_is_refused` (fails with ValueError without the fix).
- Prevention: every header value read from a response is validated before use.

## B-003: A failed scratch-dir cleanup could replace a subprocess result with an exception

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tools
- Found by: ponytail-review
- Symptom: on Linux and macOS, `shutil.rmtree` in the `finally` of `proc.run()` ran with `ignore_errors=False`; a scratch dir it could not remove raised `PermissionError` and the caller lost the real `ProcResult`.
- Root cause: `guardian/core/proc.py` `run()` ignored cleanup errors only on Windows.
- Fix: cleanup errors are ignored on every OS (`ignore_errors=True`); a leftover dir stays under `.cache/proc/` inside the workspace.
- Why this fix: the child's result is the fact; cleanup is best effort and stays inside the workspace either way.
- Regression test: `tests/core/test_proc.py::test_cleanup_failure_never_hides_the_result` (fails without the fix).
- Prevention: nothing in a `finally` block may raise over a result.

## B-004: Permission-denied test passed even with the permission branch removed

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module doctor
- Found by: break-to-prove
- Symptom: with `if "permission denied" in err.lower():` replaced by `if False:` in `guardian/core/sandbox.py` `docker_checks()`, `tests/core/test_doctor.py::test_permission_denied_is_named` still passed.
- Root cause: the test asserted only that `"permission"` appears in the detail; the generic daemon message quotes Docker's stderr, which already contains that word.
- Fix: the test asserts the permission-specific hint (`docker group`) and that the generic `not running` message is absent.
- Why this fix: the promise is that the user is told the real cause and the remedy, not that a word appears somewhere.
- Regression test: `test_permission_denied_is_named` now fails with the branch removed (break-to-prove re-run).
- Prevention: assertions on messages check the part our code adds, never text copied from tool output.

## B-005: Rebuilding over a built fixture failed on Windows: read-only git objects

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module fixtures
- Found by: break-to-prove (a sacrificial folder survived `shutil.rmtree(..., ignore_errors=True)`), then a manual run of `build.build("npm-app", d)` twice
- Symptom: `PermissionError: [WinError 5] Access is denied: '...\.git\objects\0e\f20b...'` on the second build into the same folder.
- Root cause: git writes object files read-only; `shutil.rmtree` in `tests/fixtures/build.py` `build()` cannot delete read-only files on Windows.
- Fix: `guardian/core/workspace.py` `remove_tree()` clears the read-only bit and retries; `build()` and the guard test use it.
- Why this fix: phase 1 deletes scan clones too, so the fix lives in core once instead of in each caller.
- Regression test: `tests/core/test_workspace.py::test_remove_tree_deletes_read_only_files`, `tests/contract/test_fixtures.py::test_rebuild_over_an_existing_fixture` (both fail with plain `shutil.rmtree`).
- Prevention: delete trees only through `workspace.remove_tree()`.

Also found in this module, not a code bug: the first break-to-prove of the builder's destination guard pointed the test at `docs/`, so disabling the guard would have deleted it. The command was blocked before it ran. The test now uses a sacrificial folder in git-ignored `runs/`.

## B-006: The planted-secrets .env fixture file was git-ignored and left out of the module commit

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module fixtures
- Found by: pre-commit check (`git diff --staged --name-only` listed `deploy/id_rsa` but not `.env`)
- Symptom: `git status --ignored` showed `!! tests/fixtures/repos/planted-secrets/.env`; commit `517cec8` lacks it, so a fresh clone cannot build the planted-secrets fixture.
- Root cause: `.gitignore` ignores every `.env` (local keys); the fixture's `.env` matches.
- Fix: `.gitignore` exception `!tests/fixtures/repos/**/.env` (the file holds a placeholder only); the git.md list matches.
- Why this fix: the narrowest exception; real `.env` files anywhere else stay ignored.
- Regression test: `tests/contract/test_fixtures.py::test_no_fixture_file_is_git_ignored` (fails without the exception).
- Prevention: the test runs `git check-ignore --no-index` on every fixture file.

## B-007: OSV-Scanner skips .gitignore-matched files, so a repo can hide its own lockfile

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: tool probe (`osv-scanner scan source -r` on a folder under this project's git-ignored `.cache/` found nothing: "No package sources found", exit 128)
- Symptom: directory mode visited 1 inode and made 0 extract calls; the same folder outside any git repo, or with `--no-ignore`, gave 4 extract calls and results. Ruled out: spaces in the path, the drive (both NTFS).
- Root cause: wrong assumption in design rule 9. OSV-Scanner 2.7.1 honours `.gitignore` in directory mode by default (`--no-ignore`: "also scan files that would be ignored by .gitignore"). An analysed repo can list its committed `package-lock.json` in `.gitignore` and OSV-Scanner skips it.
- Fix: every OSV-Scanner run passes `--no-ignore` (`scripts/probe_tools.py` now; `core/scanners.py` in phase 2a); DESIGN.md design rule 9 gains the row; `hostile-config` plants a `.gitignore` naming its lockfile, requirements, secret file and `.npmrc` (stored as `_gitignore`, renamed by `tests/fixtures/build.py`, so it cannot act on this project's own tree; the B-006 test caught the first attempt).
- Why this fix: the flag removes the repo's control without changing how files are found; the sweep fixture keeps every tool tested against `.gitignore`.
- Regression test: `tests/contract/test_tool_output.py::test_osv_no_ignore_defeats_hostile_gitignore` (recorded output with and without the flag); `contract/test_config_sweep` in phase 2a runs it live.
- Prevention: the config-sweep fixture includes `.gitignore`; any new tool is probed against it.

## B-008: probe_tools.py with no arguments exited at argument parsing and ran nothing

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: manual run (the background run "completed" but `probe.json` held only the earlier db stage)
- Symptom: `probe_tools.py: error: argument stages: invalid choice: ['db', 'syft', 'grype', 'osv', 'gitleaks']`; the shell reported exit 0 because the output was piped through `tail`.
- Root cause: `scripts/probe_tools.py` used `nargs="*"` with `choices` and a list `default`; argparse checks the list default against `choices` as a single value.
- Fix: `parse_args()` drops argparse `choices`, checks stage names itself (unknown names still exit with an error) and fills in every stage when none are given. A first fix with `default=None` failed the regression test: Python 3.11 also checks an empty list against `choices`.
- Why this fix: works on Python 3.11 (D1) and keeps unknown names rejected.
- Regression test: `tests/contract/test_tool_output.py::test_probe_runs_every_stage_by_default` (fails with the list default).
- Prevention: long runs are checked by their output, not by a piped exit code; record the real exit code (`PIPESTATUS`).

## B-009: OSV-Scanner reports a lower-bound version for an unpinned requirement as if installed

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: tool probe, comparing recorded output with `tests/expected/python-app.toml`
- Symptom: for `flask>=2.0` in `requirements.txt`, OSV-Scanner 2.7.1 reports package `flask` version `2.0` with 3 advisories. Syft 1.57.2 drops the entry; the expected answer is a coverage gap (no exact version).
- Root cause: wrong assumption that every scanner version is a fact. OSV-Scanner's requirements extractor takes the lower bound of a range as the version. Design rule 3 ("unknown stays unknown") is broken if s3 takes it as is.
- Fix: `guardian/steps/s3_risks.py` `merge()` labels a finding `version_source = "scanner"` when no s2 component matches the scanner's package (`identity.match_key()`); it stays visible under the scanner's purl with its manifest location. Without a plugin, s3 cannot read pins itself, so "no inventory component" is the test; s4 must not score it as a confirmed installed version.
- Why this fix: dropping the finding would hide a possible risk; trusting it would state a guess as fact.
- Regression test: `tests/contract/test_tool_output.py::test_osv_invents_a_version_for_an_unpinned_requirement` (tool behaviour); `tests/steps/test_s3_risks.py::test_unpinned_requirement_is_version_assumed_by_the_scanner` (fails when every finding is labelled inventory).
- Prevention: every probe compares tool output with known answers, not just exit codes.

## B-010: Advisory test passed with a wrong advisory id because it accepted any CVE alias match

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: break-to-prove (`GO-2020-0015` changed to `GO-2099-0001` in `tests/expected/go-app.toml`; `test_both_scanners_report_every_expected_advisory` still passed)
- Symptom: the test counted an advisory as reported when any of its CVE aliases was reported, so a wrong id with a right CVE passed.
- Root cause: the test matched OSV-Scanner by alias like Grype, though the expected ids come from the same OSV database OSV-Scanner reads.
- Fix: OSV-Scanner must report the exact expected id; Grype (GHSA ids, related vulnerabilities) still matches by id or CVE alias.
- Why this fix: each scanner is held to the strictest match its data source allows.
- Regression test: the same mutation now fails the test.
- Prevention: break-to-prove mutates ids, not only presence.

## B-011: Probe saved a made-up {} as OSV-Scanner output when the tool wrote nothing

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: manual review of each recorded output file (owner asked to verify every output)
- Symptom: `tests/fixtures/tool-output/osv-scanner-2.7.1/hostile-config.gitignore.osv.json` held `{}`; OSV-Scanner had exited 128 with empty stdout. A test read that file as if it were tool output.
- Root cause: `scripts/probe_tools.py` `stage_osv()` and `stage_gitleaks()` wrote `stdout or "{}"` / `stdout or "[]"`, so a fallback could be recorded as real output.
- Fix: a file is written only when the tool wrote stdout; the exit code and stderr stay in `probe.json`. The made-up file is deleted; `test_osv_no_ignore_defeats_hostile_gitignore` reads the recorded exit 128 and asserts no output file exists.
- Why this fix: `tool-output/` must hold only bytes a tool produced (testing.md: real tool output).
- Regression test: `test_osv_no_ignore_defeats_hostile_gitignore` (fails if the made-up file exists).
- Prevention: no default values when saving raw output; missing output is recorded as missing.

## B-012: A local path leaked into probe.json: OSV-Scanner prints paths without the drive letter

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: leakage scan of every file to be committed (owner asked for a leakage check), searching for local path parts
- Symptom: `tests/fixtures/tool-output/probe.json` held an OSV-Scanner stderr line with the workspace path relative to the drive root (`clg/github/.../supply-guardian/.cache/probe/...`). `test_no_secret_or_local_path_in_recorded_output` passed because it searched only for full absolute paths.
- Root cause: `scripts/probe_tools.py` `scrub()` replaced the absolute path forms (`D:\...`, `D:/...`, JSON-escaped) but not the drive-less form OSV-Scanner prints after "walk for root: D:\". The test had the same blind spot.
- Fix: `scrub()` also replaces each path without its drive, in every slash and escape form, longest first; the test searches for the path tail without the drive in all forms; the probe was rerun so every output is scrubbed by the fixed code.
- Why this fix: matching the path tail covers any prefix a tool adds or strips.
- Regression test: `test_no_secret_or_local_path_in_recorded_output` (failed on the old `probe.json`, passes after the rerun).
- Prevention: leakage checks search for distinctive path parts, not one exact path string. A W605 invalid escape introduced while fixing this was caught by ruff and compile-with-warnings.

## B-013: Symlink protection applied only to the clone, not to the later checkout of a ref

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module core foundation
- Found by: test review before break-to-prove (the symlink test passed on Windows whether or not the flag was set)
- Symptom: `guardian/core/gitops.py` ran `git -c core.symlinks=false clone ...`, then `git checkout --detach <ref>` without the setting. On Linux and macOS (git default `core.symlinks=true`) a symlink in the analysed repo at that ref would be checked out as a real link that a scanner could follow out of the snapshot.
- Root cause: `git -c key=value <cmd>` sets the value for that one command only; it is not written to the new repo.
- Fix: `git clone -c core.symlinks=false -c core.autocrlf=false` (clone's own option) writes both into the snapshot's config, so every later git command in that repo keeps them.
- Why this fix: one place sets it for the snapshot's life; no per-command flag to forget.
- Regression test: `tests/core/test_gitops.py::test_repo_symlink_becomes_a_plain_file` asserts `core.symlinks=false` in the snapshot's local config (fails with the old placement on every OS).
- Prevention: settings that protect a repo for its lifetime go into its config at clone time, and tests check the config, not a platform default.

## B-014: Two tests could not fail: the symlink test on Windows and the bad-purl test

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module core foundation
- Found by: break-to-prove
- Symptom: (1) with `core.symlinks=false` moved back before `clone`, `test_repo_symlink_becomes_a_plain_file` still passed; (2) with the `pkg:` prefix check removed from `identity.parse_purl()`, `test_bad_purl_is_refused` still passed.
- Root cause: (1) Git for Windows writes `core.symlinks=false` into every new repo itself, so the behaviour and config checks pass on Windows whatever our code does; (2) every bad input in the test also failed a later check, so the prefix check was never the one that fired.
- Fix: (1) `test_clone_keeps_symlinks_off_in_the_snapshot` checks the git command our code builds (the setting comes after `clone`), independent of the OS; (2) a `pkx:` case only the prefix check rejects.
- Why this fix: a test must target the line it protects, not a platform default or another guard.
- Regression test: both tests now fail under their mutations (verification record).
- Prevention: when a guard has a backstop, add an input only that guard catches.

## B-015: Four s1 behaviours had no failing test

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module s1 intake
- Found by: break-to-prove (4 of 14 mutations survived)
- Symptom: with these changes all tests still passed: walking `.git` in `_route()`; dropping the "history not scanned" note; a zip snapshot reporting a commit; `record_status()` always writing `ok`.
- Root cause: the tests checked the main result fields but not `files_seen`, the notes, the zip commit or `run.json`.
- Fix: `test_s1_invariants` compares `files_seen` with `git ls-files` of the snapshot on every fixture (two paths); `test_zip_target` asserts commit `None`, history `none` and the note; `test_zip_over_size_cap_fails_safely` reads `run.json`.
- Why this fix: each assertion targets the one line it protects; the two-path check also covers any future walk change.
- Regression test: the four mutations now fail (verification record).
- Prevention: every field a step writes gets an assertion, including run.json and notes.

## B-016: Different GitHub Actions in one repo merged into one component: purl subpath dropped

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module s2 inventory
- Found by: end-to-end output check on the test target (independent count of unique purls in `raw/syft.json`: 987; `steps/s2.json`: 985 components)
- Symptom: `pkg:github/github/codeql-action@v1#analyze`, `#autobuild` and `#init` became one component `pkg:github/github/codeql-action@v1` named after whichever came first; same for `@v2#upload-sarif` and `snyk/actions@master#setup`.
- Root cause: `guardian/core/identity.py` `canonical()` dropped the subpath and the qualifiers. The design came from a test case I wrote (`?package-id=`), not from real output; Syft 1.57.2 emits no qualifiers on any fixture or on the target.
- Fix: `canonical()` keeps the subpath and sorts qualifiers (the purl spec's canonical form); the parse test is replaced by one on real-shaped action purls.
- Why this fix: a subpath names a different package within one repo; merging them would hide which action a later CI rule flags.
- Regression test: `tests/core/test_identity.py::test_canonical_keeps_identity`, `tests/steps/test_s2_inventory.py::test_subpath_keeps_actions_apart` (both fail with the old `canonical()`).
- Prevention: identity rules are checked against the real tool output of the target, not only hand-written cases; the end-to-end check counts unique purls from the raw file independently.

## B-017: Nothing tested that the Syft wrapper refuses to overwrite raw output

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module s2 inventory
- Found by: break-to-prove (removing the existence check in `guardian/core/scanners.py` `syft()` left every test passing)
- Symptom: Syft writes its output files itself, outside `Run.write_raw()`, so without the check a second run would overwrite `raw/syft.json`. The s2 test only checked `write_raw()`.
- Root cause: the write-once promise had two writers; only one was tested.
- Fix: `tests/core/test_scanners.py` checks that an existing output stops the run before Syft starts and the file is untouched, and that our `-c` config and a workspace cache dir are always passed.
- Why this fix: tests the guard where the tool writes, not a neighbouring one.
- Regression test: `test_syft_refuses_existing_output`, `test_syft_always_gets_our_config` (both fail under their mutations).
- Prevention: every path that writes raw output gets its own write-once test.

## B-018: A plugin for an ecosystem Syft does not know was never asked for its inventory

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 1, module contract tests
- Found by: `tests/contract/test_fake_ecosystem.py::test_fake_ecosystem_is_routed_and_inventoried` (first run: 0 components, expected the 2 in `toy.lock`)
- Symptom: s1 routed `toy.lock` to the `toyeco` plugin, but s2 returned no components and no plugin call happened.
- Root cause: `guardian/steps/s2_inventory.py` `_refine()` skipped a plugin when Syft had found no components of its purl types (`if not mine: continue`). For a new ecosystem Syft has no cataloger, so the plugin was never called; the "add one folder" promise (DESIGN.md section 6) failed.
- Fix: `_refine()` calls every loaded plugin's `inventory` hook, with an empty list when Syft found none.
- Why this fix: the hook is where a plugin adds what Syft cannot see; the call is cheap and isolated by `safe()`.
- Regression test: `test_fake_ecosystem_is_routed_and_inventoried` (fails with the early exit).
- Prevention: the fake-ecosystem contract test covers an ecosystem with no Syft support.

## B-019: OSV-Scanner and Syft write Go versions differently, so a purl join marks real findings as scanner-chosen

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: tool probe (recorded go-app output read before writing the s3 join)
- Symptom: OSV-Scanner 2.7.1 reports `pkg:golang/golang.org/x/text@0.3.0`; Syft 1.57.2 and Grype 0.122.1 report `...@v0.3.0`. Joining on the purl string without qualifiers (the plan in CLAUDE.md) finds no component for any Go OSV finding, so all would be labelled "version assumed by the scanner" (the B-009 rule) and split from Grype's findings.
- Root cause: wrong assumption that both scanners spell a purl the same once qualifiers are dropped; OSV-Scanner writes the Go module version without its `v`.
- Fix: join on `guardian/core/identity.py` `match_key()`: type, lowercased namespace, generic name and version keys (the version key strips a leading `v`), subpath kept.
- Why this fix: compares parsed identity instead of spelling; stays language-free (no ecosystem names in core).
- Regression test: `tests/core/test_identity.py::test_match_key_joins_scanner_and_inventory_purls`, `tests/steps/test_s3_risks.py::test_go_version_prefix_still_joins_the_component`.
- Prevention: every join between two tools is tested on recorded output of each ecosystem fixture, not on one.

## B-020: OSV-Scanner resolves transitive dependencies over the network despite `--offline-vulnerabilities`

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: tool probe (s3 merge on recorded output: packages with no inventory component)
- Symptom: on hostile-config OSV-Scanner reports `certifi@2026.7.22`, `idna@2.7.0`, `urllib3@1.23.0` (not in the repo; certifi is the newest release at scan time); on maven-app it reports `log4j-api@2.14.1`, which Syft does not list. With `--no-resolve` both lists shrink to the repo's own entries (lodash, requests; log4j-core). On python-app resolution is attempted and fails ("resolution impossible").
- Root cause: `--offline-vulnerabilities` only makes vulnerability matching local. Transitive resolution of manifests (requirements.txt, pom.xml) stays on and queries deps.dev (the `--data-source` default) and registries. The phase 0 probe and the planned s3 flags assumed the scan was local. This breaks D20 (results depend on the day and network, not the snapshot) and D4 (deps.dev opt-in, off by default).
- Fix: `--no-resolve` on every OSV-Scanner run (`guardian/core/scanners.py` `OSV_LOCAL_ONLY`, also used by `scripts/probe_tools.py`); OSV fixture output re-recorded with it.
- Why this fix: the design already accepts "offline mode loses some transitive features" (D20); transitive data for manifest-only projects is D4's opt-in path, labelled.
- Regression test: `tests/core/test_scanners.py::test_osv_runs_local_only_with_our_config`; `tests/steps/test_s3_risks.py::test_inventory_findings_equal_expected_alias_groups` on the re-recorded hostile-config and maven-app output.
- Prevention: a probe checks every package a scanner reports against the inventory; a package with no source in the repo is a finding.

## B-021: OSV-Scanner runs Go call analysis by default, which would run the Go toolchain on the analysed repo

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: tool probe (stderr of the go-app scan: "Skipping call analysis on Go code since Go is not installed.")
- Symptom: OSV-Scanner 2.7.1 tries Go call analysis on every Go project unless told not to; it was skipped only because Go is not installed on this machine. `--help` says Rust call analysis "will run build scripts" (opt-in).
- Root cause: call analysis is on by default for Go; on a machine with Go it would load and build the untrusted repo's packages on the host (safety.md: never build analysed code on the host).
- Fix: `--no-call-analysis all` on every OSV-Scanner run (`OSV_LOCAL_ONLY`). Reachability stays the plugins' import search (D12).
- Why this fix: host safety does not depend on which toolchains happen to be installed.
- Regression test: `tests/core/test_scanners.py::test_osv_runs_local_only_with_our_config`.
- Prevention: probe stderr is read for any step that runs or builds code, not only exit codes.

## B-022: OSV fixed versions included git commit hashes from GIT ranges

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: break-to-prove follow-up (listing every advisory where the two scanners disagree on recorded output)
- Symptom: `osv_records()` gave `fixed_in = ["2.31.0", "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"]` for requests 2.19.1 GHSA-j8r2-6x86-q33q (python-app, hostile-config); urllib3 records carried up to two commit hashes. Merged findings hid it because Grype's fix wins when both report, but an OSV-only finding would show a commit hash as "fixed in".
- Root cause: `guardian/steps/s3_risks.py` `osv_records()` read `fixed` events from every range; OSV `GIT` ranges hold commit hashes, `SEMVER` and `ECOSYSTEM` ranges hold release versions.
- Fix: skip ranges of type `GIT`.
- Why this fix: a fix version is something a plan can upgrade to; a commit is not.
- Regression test: `tests/steps/test_s3_risks.py::test_osv_records_keep_release_versions_only` (fails without the type check).
- Prevention: record-level tests compare every parsed field with the raw output of each ecosystem fixture, not one hand-picked advisory.

## B-023: Four s3 tests could not fail: the advisories they used had tools agreeing

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: break-to-prove (4 of 45 mutations survived)
- Symptom: dropping Grype's severity, taking the lowest CVSS, ignoring the Grype fix preference and removing the GHSA naming rank all left `test_severity_cvss_and_fix_come_from_the_tools` and `test_alias_overlap_merges_ids_from_both_scanners` passing.
- Root cause: the tests used GHSA-35jh-r3h4-6jhm and GHSA-5rcv-m4m3-hfh7, where Grype and OSV-Scanner give the same severity, score and fix, and GHSA already sorts before GO ids; the rule under test never decided the result.
- Fix: new tests on cases where the rule decides: `test_grype_records_equal_the_raw_match_fields` (every match), `test_merge_takes_highest_score_and_grype_fix_when_tools_differ` (debug GHSA-gxpj-cx7g-858c: 5.3 vs 3.7, one fix vs four), `test_severity_known_to_one_tool_is_kept` (GO-2026-5970), `test_ghsa_names_the_finding_even_when_another_id_sorts_first` (a Bitnami-style id).
- Why this fix: a merge rule is proven only where the inputs disagree.
- Regression test: the four tests above; each fails under its mutation.
- Prevention: pick test cases where the tools disagree, found by listing disagreements in the recorded output first. Second round (B-024's choice rule, 11 mutations): 3 survived, the same class: no 4.0 versus 2.0 case, a CNA test vector that sorted after NVD's so the source rank never decided, and no check of the CVSS version OSV records state. `test_choose_cvss_order` and `test_osv_records_keep_vectors_and_release_versions` were tightened; all 3 fail now.

## B-024: The finding's CVSS was the highest score any tool gave: biased upward, CVSS versions mixed

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: owner review (REVIEW_DECISIONS R3-2)
- Symptom: debug 2.6.8 GHSA-gxpj-cx7g-858c got `cvss = 5.3`, NVD's CVSS 3.0 score; GitHub's advisory page gives 3.7 (CVSS 3.1). A single number with no version or source hid which scale and which scorer it came from.
- Root cause: `guardian/steps/s3_risks.py` `grype_records()` kept only `max()` of every base score in a match (the advisory record and its NVD related records), and `_vuln()` took `max()` again across tools. The rule was chosen as "conservative" without checking what the sources are.
- Fix: `Score` {tool, source, version, vector, score} in `guardian/core/models.py`; every score each tool gives is kept on `Vuln.scores`; `choose_cvss()` picks one by D57 (publisher's own record, then NVD primary, then others; CVSS 3.x, 4.0, 2.0; OSV-Scanner `max_severity` last). DESIGN.md Task 3 and D57.
- Why this fix: the publisher's score is the one its advisory page shows; keeping all scores lets the report show the range instead of hiding it.
- Regression test: `tests/steps/test_s3_risks.py::test_finding_matches_the_publisher_page` (8 GHSA pages), `test_merge_prefers_the_publisher_score_and_keeps_every_score`, `test_choose_cvss_order`, `test_publisher_vector_is_the_same_in_both_tools`.
- Prevention: a merge rule across tools names its source order; the known answer comes from the publisher, not from either tool.

## B-025: Advisory known answers came from osv.dev, OSV-Scanner's own data, so agreeing with them proved nothing

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module vulnerability scan
- Found by: owner review (REVIEW_DECISIONS R3-1, R3-3)
- Symptom: every `[[vulns]]` entry in `tests/expected/*.toml` cites an OSV API query; OSV-Scanner reads the same records, so `test_both_scanners_report_every_expected_advisory` could not catch a wrong advisory. Grype and deps.dev draw on the same GitHub Advisory Database and NVD (docs.deps.dev: "the security advisories from OSV").
- Root cause: wrong assumption in phase 0 (fixtures module) that a public advisory API is an independent source; no check of where each source gets its data.
- Fix: `tests/expected/ghsa-checked.toml`: 8 advisories across npm-app, python-app, go-app and maven-app, read from their GitHub Advisory Database pages before their tool output was read (debug GHSA-gxpj after; noted in the file): severity, CVSS version, score and vector, fix for the installed range, CVE. DESIGN.md section 11 says scanner agreement checks matching and parsing only.
- Why this fix: GHSA is the publisher upstream of both scanners; a human-read page is the closest independent answer available without an account.
- Regression test: `tests/steps/test_s3_risks.py::test_finding_matches_the_publisher_page` (failed before B-024's fix on the CVSS field).
- Prevention: every known-answer `source` names where that source gets its data; a source shared with the tool under test is a parsing check, said so.

## B-026: Three intel tests could not fail on the behaviour they named

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module prioritise vuln
- Found by: break-to-prove (`.claude/tools/mutate_run.py`, 45 of 48 caught on the first run)
- Symptom: three mutations passed: s4 asking EPSS for only the first CVE (`ids[:1]` in `prioritise()`); `parse_epss()` without its `status != "OK"` check; `epss()` writing a cache file for an empty CVE list.
- Root cause: weak tests, not code: `tests/steps/test_s4_prioritise.py::test_intel_is_kept_in_the_run_with_evidence` checked one EPSS row, the first CVE in sort order; the "status" case in `tests/core/test_intel.py::test_parse_epss_refuses_an_error_or_partial_response` had no `total` key, so it raised on the missing key before the status check; `test_no_cves_means_no_request` checked requests only.
- Fix: the s4 test checks `raw/intel/epss.json` holds every CVE of every finding; the error body carries `total: 0`; the empty-list test also checks that no file is written.
- Why this fix: each test now fails on exactly its named behaviour; no code changed.
- Regression test: the three tests above; each mutation now fails them.
- Prevention: break-to-prove on every new test before the commit (workflow 7b).

## B-027: Any advisory alias starting with `CVE-` went into the EPSS query string

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module prioritise vuln
- Found by: ponytail-review
- Symptom: `cves()` kept every id with the prefix `CVE-`; an alias such as `CVE-1&limit=1` would be sent as part of `https://api.first.org/data/v1/epss?cve=...`, adding a query parameter. The host stays on the allow-list, but advisory data steered a request.
- Root cause: `guardian/steps/s4_prioritise.py` `cves()` checked a prefix instead of the CVE id format; advisory ids come from scanner databases and are data (design rule 7).
- Fix: `cves()` keeps only ids matching `CVE-\d{4}-\d{4,}` (`CVE` pattern in the same file).
- Why this fix: the one place that picks CVE ids for KEV and EPSS; a malformed id then counts as "no CVE" (prior, unknown), never 0.
- Regression test: `tests/steps/test_s4_prioritise.py::test_malformed_cve_ids_never_reach_the_epss_query` (fails with the prefix check).
- Prevention: ids from tool output that go into a URL are matched against their full format first.

## B-028: Dependency paths assumed every graph root is the app

- Status: fixed (2026-11-27): gap named in the report; edges come with the npm plugin (phase 3)
- Found: 2026-11-27, phase 2a, module report
- Found by: full module check (goof `report.json` paths against goof's `package.json`)
- Symptom: of 315 goof findings, 194 paths start at `goof@1.0.1`, but 51 start at `snyk@1.278.1`, 36 at `nodemon@2.0.7`, 28 at `browserify@13.3.0` (goof devDependencies), 5 at `uglify-js@2.8.29` and 1 at `kerberos@0.0.24` (not in `package.json`). Read without a note, "snyk > ..." looks like the app's own path.
- Root cause: `guardian/core/report.py` `paths()` starts from every component with no incoming edge, and Syft 1.57.2 records no edge from the root package to devDependencies (nor any parent for some optional packages). Without a plugin, no ecosystem-neutral rule tells the app root from such a package.
- Fix: the report states how paths start (`PATH_NOTE` in `report.py`); the Syft behaviour is in `docs/SAFETY.md`; the missing edges are listed in `docs/PHASES.md` Deferred for the npm plugin.
- Why this fix: guessing the app root by name would be a language rule in core; the note keeps the path honest until a plugin supplies the edges.
- Regression test: `tests/steps/test_s8_report.py::test_dependency_path_matches_the_lockfile_edges` (asserts the note).
- Prevention: every count or path in a report is opened and checked against the target's own files (workflow 7b).

## B-029: Three report tests could not fail on the behaviour they named

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2a, module report
- Found by: break-to-prove (24 of 27 caught on the first run)
- Symptom: three mutations of `guardian/core/report.py` passed: the scanner-version warning removed; the finding score rendered from `raw_score`; the "Reachability is unknown for n" count replaced by the total.
- Root cause: weak tests in `tests/steps/test_s8_report.py`: the warning text also appears in each factor's basis; no fixture finding has an override, so score equals raw score; every fixture finding has unknown reachability, so n equals the total.
- Fix: the scanner-version test checks the warning paragraph itself; a new test floors one finding (raw 45.5, score 65) and checks both numbers; the unknown-count test gives one finding a known level first.
- Why this fix: each test now holds data where the right and the wrong code differ.
- Regression test: `test_scanner_chosen_version_reads_as_not_confirmed_with_unknown_path`, `test_override_shows_the_final_score_and_the_raw_one`, `test_unknown_factors_are_flagged_in_words`; each mutation now fails them.
- Prevention: a test's data must separate the right answer from a plausible wrong one (break-to-prove, workflow 7b).

## B-030: Six leaks tests could not fail on the behaviour they named

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2b, module leaks
- Found by: break-to-prove (34 of 40 caught before the fixes)
- Symptom: these mutations passed:
  - the at-HEAD check reduced to "file exists at HEAD";
  - the HEAD tree scanned with the repo's `.gitleaksignore` (and the snapshot scanned directly);
  - the leak status left out of the s3 status;
  - `${{` dropped from the literal check;
  - the "only Dockerfiles and workflows" guard removed.
- Root cause: weak tests in `tests/steps/test_s3_leaks.py` and `tests/rules/test_files.py`:
  - planted-secrets never keeps a file at HEAD after removing its secret;
  - in dir mode Gitleaks fingerprints use the absolute scan path with forward slashes, so the fixture's relative entry never matched either tree, and the first fix built the entry with backslashes;
  - the failure test called `leaks()`, not `risks()`;
  - the only `${{` value started with `$`;
  - the "other file" text matched no rule.
- Fix:
  - a test replaces the secret line and commits, then expects history only;
  - a test commits a `.gitleaksignore` listing the token's dir-mode fingerprint for both the snapshot and the scan tree (posix paths);
  - a `risks()` test with vulnerabilities not run and leaks ok expects inconclusive;
  - a `Bearer ${{ secrets.KEY }}` value;
  - workflow-shaped text in a non-workflow file.
- Why this fix: each test now holds data where the right and the wrong code differ.
- Regression test: `test_secret_removed_from_a_file_still_at_head_is_history_only`, `test_head_scan_never_reads_the_repo_gitleaksignore`, `test_leak_status_counts_in_the_s3_status`, `test_workflow_env_literals_but_not_secret_references`, `test_other_files_are_not_content_checked`; every mutation now fails.
- Prevention: break-to-prove before each commit (workflow 7b).

## B-031: DESIGN assumed a history cap still covers HEAD and that Gitleaks decoding is off

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2b, module leaks
- Found by: tool probe (Gitleaks 8.30.1 on planted-secrets) and `gitleaks git --help`
- Symptom:
  - with `--log-opts=--max-count=2`, Gitleaks reported 0 findings although `app/settings.py` at HEAD holds a planted key added in an earlier commit;
  - `--max-decode-depth` defaults to 5, while DESIGN Task 2b said decoding is off by default.
- Root cause: DESIGN.md Task 2b assumed "git mode scans every commit's patch, so content at HEAD is covered" also under `max_history_commits`, and took the decode default from older documentation; neither was probed in phase 0.
- Fix:
  - `steps/s3_risks.py` `_plan()` adds the HEAD dir-mode scan whenever history is capped;
  - DESIGN v3.8 Task 2b states both facts, and SAFETY.md records them.
- Why this fix: the two existing modes already cover the gap; no new mode or flag is needed.
- Regression test: `tests/steps/test_s3_leaks.py::test_capped_history_still_scans_head` (fails when the HEAD scan is dropped).
- Prevention: probe each flag combination the wrapper uses, not only the defaults.

## B-032: The s4 stage check still expected one priority per vulnerability only

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2b, module leaks
- Found by: stage invariant (full suite: 2 failed, 579 passed)
- Symptom: `test_s4_invariants[planted-secrets]` and `[hostile-config]`: priorities held `K0001`... beside the `V` ids; the check compared them with `s3.vulns` only.
- Root cause: `tests/steps/test_invariants.py` `test_s4_invariants` was not updated when `steps/s4_prioritise.py` `prioritise()` began scoring `S3Result.secrets` (consistency.md: a data shape change updates every reader).
- Fix: the check expects one priority per vulnerability and per secret.
- Why this fix: the invariant's promise is one score per s3 finding; secrets are s3 findings now.
- Regression test: `test_s4_invariants` on all 9 fixtures (fails with the old comparison on the two fixtures with secrets).
- Prevention: after changing what a step writes, search the tests for readers of that field before the full run.

## B-033: The digest check for base images could not be told apart from the tag parser

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2b, module signals
- Found by: break-to-prove (24 of 25 caught)
- Symptom: removing `"@" in image` from `guardian/rules/docker.py` `_untagged()` left `test_latest_tag_cases` passing.
- Root cause: `_untagged()` read the tag from the text after the last colon, so `node@sha256:...` looked tagged (`sha256:...`) and `node:latest@sha256:...` looked tagged too (`latest@sha256:...`): the digest check only worked by accident.
- Fix: the tag is read with the digest stripped (`image.split("@", 1)[0]`), so the explicit digest check is what keeps a digest-pinned `latest` image unflagged; test case `FROM node:latest@sha256:...` added.
- Why this fix: a digest pins the image whatever the tag says; the code now says so instead of relying on string shape.
- Regression test: `tests/rules/test_signals.py::test_latest_tag_cases[FROM node:latest@sha256:...]` (fails without the digest check).
- Prevention: break-to-prove on every rule branch.

## B-034: A made-up credential in a test tripped the repo's own leak scan

- Status: fixed (2026-11-27)
- Found: 2026-11-27, phase 2b, module signals
- Found by: full module check (Gitleaks over the files to commit: 1 finding, `curl-auth-header`)
- Symptom: `tests/rules/test_signals.py` line 99 held a curl command with an Authorization header and a made-up token to prove a signal never copies the command line; Gitleaks reports it as a leaked credential.
- Root cause: the test text in `test_signal_details_never_copy_the_command_line` used a credential shape where any marker would do.
- Fix: the marker sits in the URL (`?key=MARKER123`); the test still proves the line is never copied.
- Why this fix: committed files must scan clean, so a real leak is never hidden among test noise; no allow-list entry was added.
- Regression test: the module check's Gitleaks pass over the files to commit (0); the line-copy mutation still fails the test.
- Prevention: test strings that stand in for secrets use markers, not credential shapes.

## B-035: package.json routed to the npm plugin was reported as a coverage gap

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 3, module npm plugin
- Found by: test_edges_equal_known_answers_including_the_dev_root_edge
- Symptom: s2 on npm-app with the npm plugin gave `Gap(path='package.json', reason='no component found in this file')`; expected no gaps.
- Root cause: `steps/s2_inventory.py` `_gaps()` counts a routed manifest as covered only when a component lists it in `locations`; Syft and `packages/npm/inventory.py` `build()` listed only `package-lock.json`, although every direct dependency is declared in `package.json`.
- Fix: `inventory.build()` adds the sibling `package.json` (`Lock.manifest`, set by `read_locks()`) to the locations of the root and each direct component (`_declared()`).
- Why this fix: the location is a fact (the dependency is declared there); silencing `_gaps()` for manifests would hide real gaps for manifests with no lockfile.
- Regression test: test_edges_equal_known_answers_including_the_dev_root_edge (`res.gaps == []`), test_direct_and_dev_equal_known_answers (package.json in locations exactly for direct components).
- Prevention: plugin inventory tests assert the s2 gap list on their fixture.

## B-036: A step test downloaded a 3.5 GB Grype database: tests blocked httpx only

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 3, module npm plugin
- Found by: manual run (test session ran for minutes; `.cache/db/2026-12-06/` appeared)
- Symptom: `tests/steps/test_plugin_steps.py` ran `s3_risks.risks()` with the default config (`db_max_age_days = 1`); the 2026-11-27 snapshot was stale, so `dbcache.current()` ran `grype db update` and fetched a new database.
- Root cause: `tests/conftest.py` blocked only httpx; scanner database downloads run in the Grype and OSV-Scanner binaries through `core/proc.py`. The new snapshot then became the newest, so tests no longer scanned with the snapshot the known answers were checked on.
- Fix: a session-scoped autouse guard in `tests/conftest.py` (a function-scoped one missed module-scoped fixtures, which then fetched an OSV PyPI database) refuses `grype db update` and `--download-offline-databases` at `proc.run()` for every test and fixture and pins `dbcache.select()` on the workspace cache to `TEST_SNAPSHOT` (2026-11-27); temp roots keep the real selection. The plugin step tests allow any snapshot age, as `scan_config()` does.
- Why this fix: one autouse guard covers every present and future test; the per-test config alone would leave the next forgetful test downloading again.
- Regression test: test_db_downloads_are_blocked_in_tests (tests/core/test_dbcache.py).
- Prevention: testing.md "tests never call the network" now enforced for scanner downloads too.

## B-037: Syft links a dependency name to every installed version: 1,580 goof edges the lockfile does not support

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 3, module npm plugin
- Found by: manual run (two-path edge check, Syft vs lockfile, on goof run 20261206T122653Z-583e)
- Symptom: 3,213 Syft npm edges vs 1,649 lockfile edges; 1,580 only in Syft, e.g. `@snyk/composer-lockfile-parser@1.2.0 -> lodash@4.17.4`, `@4.17.10` and `@4.17.21`, although it requires `^4.17.13` and ships its own nested lodash. Syft gives 721 (package, dependency name) pairs more than one version.
- Root cause: Syft 1.57.2's npm lock cataloger joins a dependency by name to every package of that name instead of resolving the nearest `node_modules`; `steps/s2_inventory.py` kept every Syft edge, so the union carried the wrong ones into report paths.
- Fix: `PluginInventory.authoritative` lists purls a plugin parsed from a lockfile (`packages/npm/inventory.py` `build()`); `s2_inventory.inventory()` drops Syft's outgoing edges from them and counts them (`syft_edges_replaced`).
- Why this fix: the lockfile records the install layout Node resolves from, so its edges are exact; Syft edges stay for everything no plugin parsed (other ecosystems, yarn and pnpm).
- Regression test: test_syft_edges_from_lockfile_packages_are_replaced (tests/packages/npm/test_npm.py).
- Prevention: two-path edge comparison recorded in the module check; SAFETY.md notes the Syft behaviour.

## B-038: The B-034 entry quoted its made-up header, so the leak scan flagged BUGS.md

- Status: fixed (2026-12-06); the placeholder stays in commit `2c5f428` (made-up value, no history rewrite)
- Found: 2026-12-06, phase 3, module npm plugin
- Found by: full module check (Gitleaks over history and the files to commit: 1 `curl-auth-header` each, `docs/BUGS.md`)
- Symptom: the B-034 symptom line quoted the curl command with its placeholder token.
- Root cause: the B-034 entry in `docs/BUGS.md` copied the test text it described instead of naming it.
- Fix: the entry describes the header without quoting it.
- Why this fix: bug entries name a credential shape, they never reproduce one; the value was a placeholder, so history is left as it is.
- Regression test: the module check's Gitleaks pass over the files to commit (0 after the fix).
- Prevention: same rule as B-034, now for docs: describe secret shapes, never write them out.

## B-039: goof's `npmconf` flagged High as a typosquat of `npm-conf`, a package five years younger

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 3, module npm plugin (goof end-to-end run, result 14)
- Found by: manual review of the goof signals
- Symptom: `npm-typosquat` "npmconf vs npm-conf", score 73.5 (High). The registry gives `npmconf` `time.created` 2012-08-15 (maintainer isaacs) and `npm-conf` 2017-05-23.
- Root cause: wrong assumption in `packages/npm/signals.py` `signals()`: name distance alone was taken as evidence of copying, though a name cannot imitate one published after it.
- Fix: `registry.created()` reads `time.created` from the registry's package document (cached in `.cache/fetch/`); `signals.published_after()` keeps only popular names older than the entry. A lookalike older than all of them is counted (`typosquat_older_name`) and noted. Queried only for public entries (D63); an unknown date keeps the signal (D65).
- Why this fix: it uses the one fact that separates a squat from a coincidence and keeps the punctuation case (`crossenv`, 2017, after `cross-env`). Rejected: a hyphen-only exception (misses `crossenv`), an allow-list (hand-kept, hides the next case), lower severity (still a false High-ish signal).
- Regression test: `tests/packages/npm/test_npm.py::test_typosquat_needs_a_name_published_after_the_popular_one` (older, newer, unknown entry date, unknown popular date); 6 of 6 mutations caught. goof re-run `20261206T140044Z-981f`: 8 signals, `typosquat_older_name` 1.
- Prevention: a heuristic signal states the fact it rests on; when a fact that would refute it is one cached query away, the rule asks for it.

## B-040: `find_call_sites` hid a call on the same line as the import

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module agent harness
- Found by: break-to-prove (the import-line exclusion could be removed with no test failing)
- Symptom: for `const p = require('lodash'); p.pick(q);` the tool listed no call site.
- Root cause: `packages/npm/agent_tools.py` `find_call_sites()` skipped every line matching the import pattern, assuming an import line holds no call.
- Fix: the exclusion is gone; the call pattern (`name(` or `name.f(`) never matches the import itself.
- Why this fix: the exclusion guarded against nothing and hid real calls. Rejected: stripping the import text from the line (more code, same result).
- Regression test: `tests/packages/npm/test_npm.py::test_agent_tools_find_imports_and_call_sites` (`c.js` case); fails with the exclusion back.
- Prevention: break-to-prove every condition, not only every function.

## B-041: A second record for the same finding and agent raised FileExistsError out of `run_agent`

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module agent harness
- Found by: `tests/agents/test_harness.py::test_untrusted_text_sits_inside_a_random_boundary` (two calls on one run)
- Symptom: `FileExistsError: raw/agents/V0001/triage_analyst.json`, raised from `run_agent`.
- Root cause: `agents/recorder.py` `record()` wrote with the write-once `Run.write_raw()` under a fixed name, outside the harness's error handling, so a repeat broke R11.
- Fix: `record()` takes the next free name (`<name>-2`, `-3`, ...); raw files stay write-once.
- Why this fix: a repeat call (a retry, a second stage) is legal and must never replace or lose a record. Rejected: overwriting (breaks write-once), catching the error (loses the record).
- Regression test: the boundary test above runs two calls on one finding; it failed before the fix.
- Prevention: anything run_agent does after the model loop must not raise; record and audit are the only steps there.

## B-042: Agent audit events named their type under `type`, every other event under `event`

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module agent harness
- Found by: `tests/steps/test_invariants.py::test_s1_invariants` (KeyError `event` once s5 ran on every fixture)
- Symptom: the s1 invariant reads `event["event"]` for every audit line; agent lines had `type`.
- Root cause: `agents/harness.py` `run_agent()` wrote `{"type": "agent_call", ...}`; `core/audit.py` callers all use `event` as the type key.
- Fix: `{"event": "agent_call", ...}`.
- Why this fix: one key for the event type keeps the chain readable by one reader. Rejected: teaching readers both keys.
- Regression test: `test_s1_invariants` on every fixture (s5 now runs in the invariant runs).
- Prevention: running the new step inside the stage-check fixture catches shape drift against older readers.

## B-043: Three agent tests passed with the code they cover broken

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module agent harness
- Found by: break-to-prove (42 mutations, 3 survived)
- Symptom: (1) R1: `_vuln()` returning True for every kind still passed the zero-calls test; (2) R5: a fixed boundary still passed the random-boundary test; (3) R7: removing the line-number strip still passed the quote test.
- Root cause: (1) `tests/agents/test_orchestrator.py` only watched the calls, and `orchestrator.investigate()` also drops ids missing from s3, so the eligibility rule was never tested alone; (2) the test injected the very marker the mutation fixed, so the redraw loop hid it; (3) the quote test used a one-line quote.
- Fix: (1) the test also checks `orchestrator.select()` returns only vulnerabilities; (2) the injected marker is a different value; (3) the good quote spans two numbered lines. The jail test now checks which check refused each path.
- Why this fix: each test now fails on the mutation that survived. Rejected: dropping the redundant s3 filter (it is defence in depth).
- Regression test: the three tests named above; 42 of 42 mutations caught after the fix (plus 2 for the npm agent tools).
- Prevention: when two checks guard one rule, test each alone.

## B-044: The report heading read "AI opinion: AI opinion: affected yes"

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module agent harness
- Found by: manual review of report.html from the scripted goof run (`.cache/p4-scripted/`)
- Symptom: every opinion heading repeated the prefix.
- Root cause: `agents/orchestrator.py` `outcome()` put "AI opinion:" into the label, and `core/report.py` `_opinion()` adds it again.
- Fix: labels are plain conclusions ("affected yes, challenge agreed", "disputed: ...", "likely not affected (AI)"); the report adds "AI opinion:" once.
- Why this fix: the R14 label belongs to the display; s5 keeps the conclusion. Rejected: stripping the prefix in the report.
- Regression test: `tests/agents/test_report_ai.py::test_report_labels_ai_output_with_evidence_and_counts` asserts the prefix appears once.
- Prevention: open the rendered output of every module, not only its numbers (workflow 7b).

## B-045: Two eval tests passed with challenger cases missing their triage and extra files

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: break-to-prove (9 mutations of the eval runner and prompts, 2 survived)
- Symptom: dropping the seeded triage from a challenger task, or dropping a case's `extra_files`, left every eval test green.
- Root cause: `tests/agents/eval/test_eval.py` drove every case with an oracle model that ignores its input, so nothing looked at what `runner._build()` handed the agent.
- Fix: `test_challenger_cases_get_the_seeded_triage_and_their_extra_files` reads the request C10 sends and the file it writes.
- Why this fix: a challenger case without the triage under review measures nothing; only the request shows it. Rejected: a stricter oracle (it would test the oracle).
- Regression test: the test above; both mutations now fail it (9 of 9 caught).
- Prevention: when a scripted model stands in for a live one, one test must read what the model was sent.

## B-046: A rate-limit answer (HTTP 429) failed the agent at once

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: first live calls (smoke run of eval cases T01 and C01 on three Groq models)
- Symptom: 4 of 6 agent calls ended `failed` with "HTTP 429 for api.groq.com/openai/v1/chat/completions"; Groq's free tier allows 8,000 tokens a minute per model and one agent call uses several thousand.
- Root cause: `core/llm.py` `Client.chat()` turned every `HttpError` into `LlmError`, and `core/http.py` `post_json()` kept neither the status nor the server's Retry-After.
- Fix: `HttpError` carries `status` and `retry_after`; `Client.chat()` waits on 429 as the server asks (else 4 s, 8 s, ...), at most `RATE_LIMIT_RETRIES` (3) times and `RATE_LIMIT_WAIT_S` (90 s) in total; other errors are never retried. The eval runner gives each case a 900 s deadline so waits do not end a case as `budget`.
- Why this fix: a rate limit is a request to wait, not a failure of the model; bounded waits keep R10 and R11 intact. Rejected: client-side token pacing (needs per-model limits we would have to keep in sync).
- Regression test: `tests/core/test_llm.py::test_rate_limit_waits_as_asked_then_succeeds`, `test_rate_limit_retries_are_bounded`, `test_rate_limit_without_retry_after_backs_off`.
- Prevention: probe the live provider (limits, errors) before relying on it, as for every tool (workflow step 2).

## B-047: The pinned model `llama-3.3-70b-versatile` no longer exists on Groq

- Status: fixed (2026-12-07, owner decision D69)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: first live call: HTTP 404 `model_not_found`, "The model `llama-3.3-70b-versatile` does not exist or you do not have access to it"
- Symptom: every agent call fails; `GET /openai/v1/models` for this key lists `openai/gpt-oss-120b`, `openai/gpt-oss-20b` and `qwen/qwen3.8-27b` as the chat models.
- Root cause: D51 (2026-11-27) pinned a model id without a check against the provider's live list; hosted model ids are retired.
- Fix: `[agents] model = "openai/gpt-oss-120b"`, `challenger_model = "qwen/qwen3.8-27b"` (owner, D69); the eval runner measures candidates with `--model` and `--challenger-model`.
- Regression test: `tests/core/test_llm.py::test_each_role_gets_its_own_model`.
- Prevention: `guardian doctor` could check the pinned model id against the provider's list when a key is set.

## B-048: Groq's 400 `tool_use_failed` (a tool call the model wrote badly) failed the agent

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: hold-out eval on `openai/gpt-oss-120b` (8 of 27 runs `failed` with HTTP 400 after a tool round)
- Symptom: "HTTP 400 for api.groq.com/openai/v1/chat/completions"; the recorded conversations replayed with status 200, so the request was well formed and the 400 came from the model's own output.
- Root cause: `core/http.py` `post_json()` dropped the error code with the body, so `core/llm.py` `Client.chat()` could not tell a model-side tool-call failure from a bad request.
- Fix: `post_json()` keeps `error.code` when it is a short snake_case token (never the message, which may echo the request); `Client.chat()` retries once on 400 `tool_use_failed` (`TOOL_USE_RETRIES`).
- Why this fix: the model's output is not deterministic enough to fail the call on one malformed tool call; one retry is bounded. Rejected: reading Groq's `failed_generation` (model text in an error path, and provider-specific).
- Regression test: `tests/core/test_llm.py::test_tool_use_failed_is_retried_once` (one failure recovers; two fail with the code only).
- Prevention: keep a provider's error code, never its message.

## B-049: An agent that kept calling tools never answered: all 3 runs of H07 ended `budget`

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: hold-out eval on `openai/gpt-oss-120b` (H07: 8 tool calls, `max_turns 8 reached`, repeated reads and searches)
- Symptom: the Challenger searched until the turn limit; the model was never told it had to stop.
- Root cause: `agents/harness.py` `_run()` offered the tools on every turn, so the last allowed turn could only end in another tool call.
- Fix: on the last turn, or once `max_tool_calls` is used, the tools are withdrawn and a user message asks for the final JSON; a tool call then is `budget` and no tool runs.
- Why this fix: budgets stay as hard as before (R10); the model gets the chance to answer inside them. Rejected: raising `max_turns` (only moves the limit).
- Regression test: `tests/agents/test_harness.py::test_last_turn_withdraws_the_tools_and_asks_for_the_answer`; `test_a_model_that_never_stops_ends_in_budget` checks no tool runs on the last turn.
- Prevention: a hard limit the model cannot see needs a visible last step.

## B-050: The record lacked the model's final answer text

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: diagnosing a dropped claim in eval case H06 (the raw answer was not in `raw/agents/`)
- Symptom: the record's last message was the last tool result; only the parsed and checked data was kept.
- Root cause: `agents/harness.py` `_run()` broke out of the model loop before appending the final answer; the repair path appended it only on failure.
- Fix: the final answer is appended before the schema gate; the repair path adds only its request.
- Why this fix: R12 stores outputs as written; a dropped claim can only be explained from the raw answer.
- Regression test: `tests/agents/test_harness.py::test_the_final_answer_text_is_recorded`.
- Prevention: the record test now reads the assistant messages, not only the result.

## B-051: Correct quotes were dropped for a line-number prefix or typographic marks

- Status: fixed (2026-12-06)
- Found: 2026-12-06, phase 4, module triage agents
- Found by: hold-out eval on `openai/gpt-oss-120b`: 5 of 14 answered runs had a claim dropped as "quote not found", one forcing a Challenger to `unclear`; its answers use typographic hyphens (U+2011)
- Symptom: quotes that read the same as the cited code did not match.
- Root cause: `agents/claims.py` `_norm()` only collapsed whitespace; the quote side kept a copied "N: " prefix and typographic dashes and quotes.
- Fix: `_norm()` drops "N: " line prefixes and maps typographic dashes and quotes to ASCII on both sides.
- Why this fix: these differences carry no meaning; a made-up quote still fails (`test_quote_must_match_the_cited_evidence`). Rejected: fuzzy matching (would let near-quotes through).
- Regression test: `tests/agents/test_harness.py::test_quote_with_line_number_or_typographic_marks_still_matches`.
- Prevention: run the claim check on real model output before trusting its drop counts.

## B-052: A second pytest session deleted the first one's temp files

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 4, D69/D70 full suite (third time: 2026-11-27 and phase 2a too)
- Found by: full suite while another session ran pytest in the same workspace: 24 invariant tests failed with FileNotFoundError and one with an evidence id missing from a half-rewritten `evidence.jsonl`; all 24 pass run alone
- Symptom: module fixtures under `.cache/pytest/inv0/runs/` vanished between being built and being read.
- Root cause: `pyproject.toml` `addopts` fixed `--basetemp=.cache/pytest`; pytest deletes a given basetemp at every session start, so two sessions shared and wiped one folder.
- Fix: no fixed basetemp; `tests/conftest.py` sets `PYTEST_DEBUG_TEMPROOT` to `.cache/pytest`, so each session gets its own locked `pytest-of-<user>/pytest-N` there (pytest keeps the last 3).
- Why this fix: temp stays inside the workspace (D54) and parallel sessions cannot collide. Rejected: the "never run two pytest sessions" rule (a habit, broken three times).
- Regression test: `tests/core/test_workspace.py::test_each_pytest_session_gets_its_own_temp_folder` (fails with any fixed `--basetemp`).
- Prevention: shared mutable paths get a per-process name, not a usage rule.

## B-053: Two CLI tests stubbed default_model with its old signature

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 4, D69/D70 full suite
- Found by: full suite: `TypeError: <lambda>() takes 1 positional argument but 3 were given`
- Symptom: `test_cli_run_runs_s3_and_fails_when_it_is_not_ok` and `test_cli_run_runs_s4_after_s3_and_fails_when_it_is_not_ok` failed in `role_models()`.
- Root cause: D69 changed `steps/s5_investigate.py` `default_model(cfg)` to `default_model(cfg, role, replay)` and `role_models()` calls it with three arguments; the stubs in `tests/steps/test_s3_risks.py` and `tests/steps/test_s4_prioritise.py` kept one.
- Fix: both stubs take `(cfg, role="", replay=None)`.
- Why this fix: the stubs must accept what the real function accepts; the CLI path is unchanged.
- Regression test: the two CLI tests themselves (fail with the old stub).
- Prevention: after a signature change, grep for monkeypatched stubs of that name, not only callers.

## B-054: A safe direct dependency's spec was rewritten because a nested copy was vulnerable

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module remediation
- Found by: manual run (full module check: opening every goof plan in `steps/plans.json`, run `20261206T191515Z-9400`)
- Symptom: plan for mongodb (vulnerable 2.0.46 nested under mongoose) edited `dependencies.mongodb` from `^3.5.9` to `^3.1.13`, lowering the declared range of a direct dependency whose installed 3.x copy was not reported.
- Root cause: `packages/npm/remedy.py` `plan_fix` rewrote every direct spec of the package whenever any copy at a planned version was in the lockfile, without checking that the top-level copy (`node_modules/<name>`, the direct one) was itself one of the vulnerable versions.
- Fix: the direct spec is rewritten only when the top-level copy is at a planned version; otherwise only the `"$name"` override is added, so nested copies follow the direct spec.
- Why this fix: the plan's intent is to move vulnerable copies; a safe direct copy needs no edit, and `"$name"` is the npm way to align nested copies with it. Checking in `s5_plans` instead would need lockfile knowledge the core does not have.
- Regression test: `tests/packages/npm/test_remedy.py::test_safe_direct_copy_keeps_its_spec_and_nested_copies_follow_it` (fails without the fix: an extra `dependencies.mongodb` edit).
- Prevention: the full module check opens every plan with a direct edit and compares old and new specs.

## B-055: Two CLI tests ran the real plans step on a stub run folder

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module remediation
- Found by: full suite: `AttributeError: 'types.SimpleNamespace' object has no attribute 'read_step'` in `s5_plans.plans`
- Symptom: `test_cli_run_runs_s3_and_fails_when_it_is_not_ok` and `test_cli_run_runs_s4_after_s3_and_fails_when_it_is_not_ok` failed after `guardian run` gained the plans step.
- Root cause: both tests stub every step `cli.cmd_run` calls on a `SimpleNamespace` run; the new `s5_plans.plans` call in `guardian/cli.py` `cmd_run` was not stubbed.
- Fix: both tests stub `cli.s5_plans.plans`.
- Why this fix: the tests check step order and exit codes, not plans; the CLI path stays as built.
- Regression test: the two CLI tests themselves.
- Prevention: same as B-053: a new step in `cmd_run` means grepping the tests that stub `cmd_run`'s steps.

## B-056: Two plan mutations survived break-to-prove

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module remediation
- Found by: break-to-prove (36 of 38 caught on the first pass)
- Symptom: removing `fix.manual is not None` from `steps/s5_plans.py` `_package_plan` left `test_plugin_manual_reason_failure_and_missing_plugin_give_manual_plans` passing; removing the version filter from `packages/npm/remedy.py` `plan_fix` left `test_lockfile_without_manifest_or_package_not_in_a_lockfile_is_manual` passing.
- Root cause: the test's fake plugin never returned edits and a manual reason together, so the check was unobserved; the second mutation was mapped to a test whose lockfile holds only the safe version, where the filter changes nothing.
- Fix: the fake plugin gains a `both` mode (edits plus a manual reason) and the test asserts the plan stays manual with no edits; the version filter mutation is checked against `test_safe_direct_copy_keeps_its_spec_and_nested_copies_follow_it` (a safe top-level copy beside a vulnerable nested one), which fails without it.
- Why this fix: a plugin that names a reason must win over edits it also returned; the filter's job shows only when safe and vulnerable copies sit in one lockfile.
- Regression test: the two tests above; both mutations now fail them (38 of 38).
- Prevention: each mutation is mapped to the test whose fixture can observe the changed branch.

## B-057: npm versions sorted a prerelease above its release

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module remediation
- Found by: ponytail-review (case taken from goof: express-fileupload's fixed versions include `1.1.6-alpha.6`)
- Symptom: with fixes at `1.1.6-alpha.6` and `1.1.6`, `s5_plans.lowest_fix` with the npm key returned `1.1.6-alpha.6`, which semver orders below `1.1.6`, leaving the second advisory unfixed.
- Root cause: the npm plugin did not override `PackageType.version_key`; the generic `identity.generic_version_key` puts text parts after numbers, so `1.1.6-alpha.6` sorted after `1.1.6`.
- Fix: `packages/npm/remedy.py` `version_key` follows semver 2.0.0 precedence (prerelease below its release, numeric identifiers below alphanumeric, build metadata ignored); `Npm.version_key` uses it; non-semver strings keep the generic key.
- Why this fix: DESIGN.md section 6 makes `version_key` the plugin's job ("semver order"); the generic key stays language-free and is still used for joins in s3.
- Regression test: `tests/packages/npm/test_remedy.py::test_version_key_follows_semver_precedence` (semver.org section 11 example) and `::test_a_prerelease_fix_never_stands_in_for_its_release`.
- Prevention: plans compare versions only through the plugin's `version_key`.

## B-058: Two review findings in plans and edits

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module remediation
- Found by: ponytail-review
- Symptom: (1) a secret found only in history got the reason "then remove it from the file", but no file at HEAD holds it; (2) `json_set` on a minified one-line `package.json` rewrote it with 2-space indents, so the A2 diff showed the whole file.
- Root cause: (1) `steps/s5_plans.py` `_secret_plan` used one reason for every secret; (2) `core/edits.py` `_indent` fell back to 2 when no line was indented.
- Fix: (1) `ROTATE_HISTORY_REASON` for history-only secrets; (2) `_indent` returns None for a one-line file, so it stays on one line.
- Why this fix: the reason must be an action the reader can take; the diff must show only what the plan changes.
- Regression test: `tests/steps/test_s5_plans.py::test_each_secret_gets_a_manual_plan_never_an_edit`, `tests/core/test_edits.py::test_json_set_keeps_a_one_line_file_on_one_line`.
- Prevention: the review checks every manual reason against both secret kinds (HEAD and history).

## B-059: The only-HTTP-approves scan missed a write named in the receiver

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module approval API
- Found by: `contract/test_only_http_approves.py::test_the_scan_sees_a_planted_writer` (the planted `run.root.joinpath(APPROVALS).write_text(data)` was not reported)
- Symptom: the scan reported 1 of the 2 planted writes; a module writing approvals.json as `(run.root / APPROVALS).write_text(...)` would pass the contract test.
- Root cause: `_approval_writes` looked for APPROVALS only in the call's arguments and keywords, while a method call carries the target path in `call.func` (the receiver).
- Fix: the whole call node is searched (`_mentions_approvals(n)`), receiver included.
- Why this fix: every way to name the file (argument, receiver, keyword) is inside the call node; searching the node covers all of them without listing forms.
- Regression test: `test_the_scan_sees_a_planted_writer` (2 hits expected; 1 without the fix).
- Prevention: each AST contract test plants every write shape it must catch and asserts the count.

## B-060: Five gate mutations survived break-to-prove

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module approval API
- Found by: break-to-prove (27 of 32 caught on the first pass)
- Symptom: removing the run id check or the set id check in `api/routes_approval.py`, the plan_hash match in `steps/gate_a.py` `approved_plans`, the same-package branch in `conflicts`, or the conflict guard in `build_set` left the mapped tests passing.
- Root cause: the id tests used `%2F` traversals, which Starlette decodes before routing so they match no route and never reach the checks; no test changed a plan after its approval; both same-package test plans also set the same key, so the key-clash branch hid the package branch; HTTP refuses conflicting approvals, so `build_set`'s guard was never reached.
- Fix: id tests use names that reach the checks (`notarun` and `..` beside real `steps/` folders, set id `..`); new tests `test_a1_approval_lapses_when_the_plan_changes`, `test_same_package_through_different_keys_is_a_conflict`, `test_build_set_refuses_conflicting_plans_even_if_both_stand` (stubs `approved_plans`; no approval is written).
- Why this fix: each check now has a case only it can refuse; the guards stay (defence in depth for plans that change after approval).
- Regression test: the tests above; all 32 mutations fail them.
- Prevention: id and traversal tests use inputs that survive URL decoding and routing.

## B-061: The Host allow-list accepted the test client's host name

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module approval API
- Found by: ponytail-review
- Symptom: `api/app.py` `LOCAL_HOSTS` held `testserver` so FastAPI's TestClient passed the Host check; a LAN DNS name `testserver` pointing at an attacker's page could then reach the loopback API by DNS rebinding.
- Root cause: test needs shaped production config in `guardian/api/app.py`.
- Fix: `LOCAL_HOSTS` is `127.0.0.1` and `localhost`; test clients use `base_url="http://127.0.0.1"` (`tests/steps/gates_helpers.py`, `tests/steps/test_invariants.py`).
- Why this fix: the allow-list exists to refuse every other name; tests adapt to production, not the reverse.
- Regression test: `tests/steps/test_gates.py::test_only_local_hosts_and_json_bodies_are_served` (sends Host `testserver`, expects 400).
- Prevention: no test-only value in `guardian/` config; review greps for `testserver`.

## B-062: Two sandbox mutations survived break-to-prove

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module sandbox
- Found by: break-to-prove (first pass)
- Symptom: removing `a.decision != "approve"` from `steps/s6_sandbox.py` `_approved` left `test_s6_refuses_a_set_not_approved_at_a2` passing; removing the `node_modules` skip in `packages/npm/sandbox.py` `move_npmrc` left the relock tests passing.
- Root cause: the refusal test had a set with no A2 decision at all, never a rejected one; the skip guarded `.npmrc` files under `node_modules`, which npm never reads, so no behaviour depended on it.
- Fix: the refusal test also rejects the set through HTTP and expects the same refusal; the skip was deleted (moving every `.npmrc` out of the throwaway copy is simpler and at least as safe). The gate test for "no Docker" now pins the npm relock's own reason, and `test_set_notes_carry_the_relock_findings` covers the findings reaching the set notes.
- Why this fix: a check no input can observe is either tested with the input that needs it or removed.
- Regression test: the tests above; 37 of 37 sandbox mutations fail them.
- Prevention: each refusal test covers every standing decision that must be refused (none, reject).

## B-063: s6 rescan found no scanner run for a relative run folder

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, module sandbox
- Found by: manual run (scripted-Docker s6 on a copy of the goof run, `results/19-sandbox/`)
- Symptom: rescan `not_run` "no scanner ran on the applied copy"; by hand, OSV-Scanner exit 127 "failed to resolve path ... .cache\proc\p-...\.cache\e2e-s6\..." and Syft exit 1.
- Root cause: `steps/s6_sandbox.py` `rescan` passed `scan_dir` to `core/scanners.py` as given; every scanner runs from an empty working folder under `.cache/proc/` (`core/proc.py`), so a relative path resolved inside that folder. `guardian` itself always passes the absolute `runs/`, but the API and tests accept any runs folder.
- Fix: `rescan` resolves `scan_dir` before calling the scanners.
- Why this fix: the scanner wrappers' contract is absolute paths (as s3 gets from `workspace.RUNS`); s6 is the caller that can receive another root.
- Regression test: the scripted-Docker run on a relative-free copy now rescans (36 targeted findings still reported, verdict FAILED, as the scripted relock does not regenerate the lockfile); unit tests stub `rescan`.
- Prevention: paths handed to `core/scanners.py` are resolved first.

## B-064: A second s6 run on a set crashed when the first wrote no install log

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 5, end-of-phase ponytail-audit
- Found by: ponytail-audit (reading `s6_sandbox.validate` against the write-once `raw/` rule), then reproduced by `test_rerunning_s6_on_a_set_never_reuses_an_attempt`
- Symptom: `FileExistsError: ... raw\rescan\A0001-1\syft.json` on the second `guardian step s6` for one set, when the first run's install did not run (Docker exit 125: image not pulled).
- Root cause: `steps/s6_sandbox.py` `validate` numbered attempts by counting `raw/sandbox/<set>-*-install.log`; an install that did not run writes no log, so the next run reused `<set>-1` and the rescan hit its own write-once files (`core/scanners.py` `syft` and `Run.write_raw` refuse existing output).
- Fix: `_attempt` returns the first `<set>-<n>` that no work copy, rescan folder or sandbox log uses.
- Why this fix: `raw/` is write-once by design, so the attempt number must come from what exists there, not from one kind of log; the work copy check alone fails once `work/` is cleaned.
- Regression test: `tests/steps/test_s6_sandbox.py::test_rerunning_s6_on_a_set_never_reuses_an_attempt` (two runs with no install, `work/` cleaned between them); both mutations fail it.
- Prevention: every write-once path is named from a counter that looks at the write-once folder itself. The test's scripted sandbox now reports `ran=False` for not_run, like `run_box`.

## B-065: grype_records assumed every match has a locations list

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: tool probe (Grype 0.122.1 on a purl list, before the s3 code was written)
- Symptom: every match in purl mode has `"artifact": {"locations": null, ...}`; `art.get("locations", [])` returns None and `for loc in None` raises TypeError, so the purl scan would crash s3.
- Root cause: `steps/s3_risks.py` `grype_records` read locations with a default that applies only to a missing key, not to an explicit null; SBOM input always carried a list.
- Fix: `art.get("locations") or []`; the record's location is None and the finding takes the component's locations in `merge`.
- Why this fix: the null is Grype's real output for input without files (SAFETY.md); a default on the read covers both missing and null.
- Regression test: `tests/steps/test_s3_risks.py::test_purl_scan_records_equal_known_answers` on the recorded `python-pyproject-app.purls.grype.json`.
- Prevention: parsers are tested on each input mode the tool is run in, recorded from the pinned tool.

## B-066: probe_tools.scrub misses an 8.3 short path given as the fixture root

- Status: won't fix (the probe and every test pass workspace paths under `.cache/`, which scrub covers; the leak scan in the module check catches any miss)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: manual run (leak grep of a recording made from the session scratch folder)
- Symptom: `source.target` kept a user-folder short path in a scrubbed Grype output.
- Root cause: `scripts/probe_tools.py` `scrub` replaces `fixture_root.resolve()`, the long path form; a root passed as an 8.3 short path is never matched.
- Fix: none; the recording was redone from `.cache/probe/purls/` and holds `@@FIXTURE@@`.
- Why this fix: recordings are only made from workspace folders (D54); widening scrub is not needed for that path.
- Regression test: none (won't fix); `contract/test_tool_output` and the module check's text leak scan cover committed recordings.
- Prevention: record tool output only from folders under the workspace.

## B-067: inventory.build dropped a Syft component sharing a PEP 503 name and version

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: ponytail-review of the module diff
- Symptom: two Syft components such as `pkg:pypi/Jinja2@2.10` and `pkg:pypi/jinja2@2.10` collapse into one; the other is missing from s2, with its findings and evidence.
- Root cause: `packages/python/inventory.py` `build` keyed the components it returns by (PEP 503 name, version), so a second purl with the same key overwrote the first.
- Fix: the lookup maps each key to every component with it; `build` returns every input component plus the pins it adds, and marks each match.
- Why this fix: s2 replaces the plugin's components with what `inventory` returns, so the hook must never drop one it was given.
- Regression test: `tests/packages/python/test_python.py::test_build_keeps_every_component_sharing_a_name_and_version`.
- Prevention: a plugin's inventory returns every component it received; lookups keyed by a normalised name hold lists.

## B-068: routing test never checked a file under .venv/ alone

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: break-to-prove (dropping `.venv` from `detect.INSTALLED` left the test passing)
- Symptom: a `.venv/requirements.txt` would be routed as a project manifest with no failing test.
- Root cause: `tests/packages/python/test_python.py::test_kind_of_routes_project_files_not_installed_copies` used `.venv` only in a path that also holds `site-packages`, which hides the file by itself.
- Fix: a `.venv/requirements.txt` case.
- Why this fix: each name in `INSTALLED` needs a path only it hides.
- Regression test: the same test; the mutation now fails it.
- Prevention: one routing case per vendor folder name.

## B-069: OSV database move into the snapshot crashed the run on a brief Windows lock

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: end-to-end run (`guardian run` on the python-app fixture, first PyPI download into snapshot `2026-12-06`)
- Symptom: `PermissionError: [WinError 5] Access is denied` renaming `staging-*/osv-scalibr/PyPI` into the snapshot; the traceback ended the run after s2, so s3 to s8 never wrote a file.
- Root cause: `core/dbcache.py` `add_missing_osv` renamed the folder once with `os.replace`, right after OSV-Scanner wrote a 38 MB zip in it; on Windows 11 that first rename is refused and one 2 s later succeeds (reproduced on a fresh staging folder). The `PermissionError` was not a `DbError`, so s3 could not record it.
- Fix: `_move` retries the rename up to 5 times (waits 1 to 4 s), then raises `DbError`, which s3 records as a note before running OSV-Scanner again.
- Why this fix: the lock clears in seconds; a lasting one must leave a recorded, inconclusive s3, never a crashed run (D20).
- Regression test: `tests/core/test_dbcache.py::test_add_missing_osv_waits_out_a_brief_lock` and `::test_add_missing_osv_lasting_lock_is_db_error`.
- Prevention: filesystem calls on fresh downloads raise the module's own error type, which the step records.

## B-070: vendored test passed when the file name itself was checked against vendor_dirs

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module python plugin
- Found by: break-to-prove (`rel_path.split("/")` without `[:-1]` in `PackageType.vendored` left the test passing)
- Symptom: a file named like a vendor folder (`a/deps` with `vendor_dirs = ("deps",)`) would count as inside it with no failing test.
- Root cause: `tests/core/test_plugins.py::test_base_kind_of_skips_vendor_dirs` checked only through `kind_of`, and no manifest pattern equals a vendor folder name, so the two forms gave the same answers.
- Fix: the test calls `vendored` directly on a path ending in the folder name.
- Why this fix: `vendored` is a hook on its own (the Python `leaks` filter uses it), so it is tested on its own.
- Regression test: the same test; the mutation now fails it.
- Prevention: a helper used by more than one hook is tested directly, not only through one caller.

## B-071: archive reading placed in core/fetch.py, which must never unpack anything

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module more agents
- Found by: `tests/core/test_fetch.py::test_fetch_never_executes_or_unpacks_anything`
- Symptom: the guard test failed with `tarfile` among `core/fetch.py`'s imports after `members` and `read_member` were added there.
- Root cause: wrong placement in `core/fetch.py`: DESIGN.md section 5 gives capped archive reads to `core/safety.py` (safe unzip, size caps) and keeps fetch to download and hash.
- Fix: `_files`, `members`, `read_member`, `MAX_MEMBERS` and `MAX_FILE_BYTES` moved to `core/safety.py`, raising `SafetyError`; `agents/packages.py` and `packages/npm/agent_tools.py` call them there.
- Why this fix: the guard keeps the one module that talks to registries free of anything that opens their bytes; the caps already live in `safety.py`.
- Regression test: the guard test (fails with the old placement); `tests/core/test_safety.py::test_archive_reads_are_capped`, `::test_archive_members_drop_the_top_folder_and_escaping_names`, `::test_an_unreadable_archive_is_a_safety_error`.
- Prevention: CODEMAP checked for the owning module before adding a function.

## B-072: read_diff on an unreadable archive raised a tarfile error instead of a refusal

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module more agents
- Found by: ponytail-review of the B-071 move
- Symptom: `read_diff` called `members()` with no error handling; a corrupt fetched copy would end the agent call with an uncaught `tarfile.ReadError` instead of a tool refusal the model sees.
- Root cause: `packages/npm/agent_tools.py` `read_diff` checked membership with the bare archive call, while `_text` and `list_package_files` converted errors.
- Fix: `_members` helper turns `SafetyError` into `ToolRefused`; `list_package_files` and `read_diff` both use it.
- Why this fix: every archive call from an agent tool goes through one converter, so no tool can leak a parser error.
- Regression test: `tests/agents/test_inspect_review.py::test_archive_tools_read_only_fetched_copies` (unreadable copy refused).
- Prevention: agent tools catch the module error type of every core call they make.

## B-073: s8 number check joined the text of a key shown twice

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module more agents
- Found by: stage invariant (`tests/steps/test_invariants.py::test_s8_invariants`, 4 fixtures)
- Symptom: `AssertionError: len.s5.reviews`, `33.0 == 3.0`.
- Root cause: `report.html` shows `len.s5.reviews` in the plan-review section and in the AI summary line; `tests/steps/test_s8_report.py` `Numbers.handle_data` appended text per key across elements, so two correct "3"s read as "33". The report was right; the checker was wrong.
- Fix: `Numbers` collects each keyed element on its own and asserts a repeated key shows the same text as before.
- Why this fix: a number may appear in more than one place; each place must still equal `steps/*.json`, which the per-element check now proves.
- Regression test: `test_s8_invariants` on all fixtures; `tests/agents/test_inspect_review.py::test_report_shows_reviews_and_inspections_as_ai_opinions`.
- Prevention: the parser now fails on a repeated key with different text, so a stale duplicate cannot pass.

## B-074: BUGS.md held a raw carriage return inside a path

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module more agents
- Found by: manual check (`git diff --stat` showed the whole of `docs/BUGS.md` changed after a one-entry edit)
- Symptom: B-064's symptom read `raw<CR>escan\A0001-1\syft.json`; `git ls-files --eol` listed the file as `-text`, so autocrlf kept CRLF in the index; a Python text-mode rewrite turned the CR into a line break.
- Root cause: the B-064 entry was written from a Python string where `\r` in `raw\rescan` was an escape, not a backslash.
- Fix: the byte replaced by a backslash; the file is plain text again and git stores it with LF like the other docs (one whole-file line-ending change in this commit).
- Why this fix: the text is a Windows path; a control character in a doc breaks diffs and greps.
- Regression test: none (documentation); `git ls-files --eol docs/` shows no `-text` doc.
- Prevention: doc edits go through the Edit tool or byte-level writes; `git ls-files --eol` checked before each commit.

## B-075: five new-agent tests passed with the code they cover broken

- Status: fixed (2026-12-07)
- Found: 2026-12-07, phase 6, module more agents
- Found by: break-to-prove (`.cache/mutations-agents.json`, 31 of 36 caught on the first pass)
- Symptom: these mutations left their tests passing: `select_packages` without `s.target == "package"`; `Inspection.base_note` always None; `Npm.archive_ref` without the private-scope refusal; `_agent_block` without the `breaking_risk` line; `_actionable` without `p.kind == "actionable"`.
- Root cause: `tests/agents/test_inspect_review.py` gave its CI and container signals no purl (the purl check alone excluded them), checked `base_note` nowhere, asserted only the review heading, and capped plan selection at 3 so the manual plan never reached the list; `tests/packages/npm/test_npm.py` tested the private scope through `base_version` only.
- Fix: CI and container signals carry a purl; `test_inspection_without_a_base_says_why`; the report test asserts `breaking risk: <strong>unclear</strong>`; the manual plan has a target version and selection runs uncapped too; the private-scope test also calls `archive_ref`.
- Why this fix: each test now holds the one input that only the guarded condition excludes.
- Regression test: the same tests; `.cache/mutations-agents-retry.json` and `-retry2.json`: 5 of 5 caught.
- Prevention: a filter test includes an input every other condition lets through.

## B-076: Groq 400 `tool_use_failed` twice on the answer turn: 5 of 12 Package Inspector hold-out runs, PH04 3 of 3

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 6, module more agents
- Found by: live hold-out eval (`eval-20261208T052830Z.json`, groq `openai/gpt-oss-120b`)
- Symptom: PH01-0, PH02-1, PH04-0, PH04-1, PH04-2 ended `failed` with "HTTP 400 tool_use_failed for api.groq.com/openai/v1/chat/completions" after B-048's one retry, each on the turn after the model had read the install script (PH04: after `refused: setup.bin is a binary file`), where it should give its JSON answer. Expected: an answer (PH04: `unclear`).
- Root cause: on a turn that still offers tools, gpt-oss-120b sends its final JSON as a call to a tool named `json`; Groq refuses it ("attempted to call tool 'json' which was not in request.tools"). Confirmed by a scratch probe that kept Groq's 400 bodies for one live PH04 run: both rejected generations were `{"name": "json", "arguments": {"verdict": "unclear", ...}}`, the right answer. Resending the same request (B-048) repeats it. `agents/harness.py` `_run()` offered the tools on every turn but the last, and on the R6 repair turn, so the failure surfaced as `failed`.
- Fix: `core/llm.py` `Client.chat()` raises `OutputRejected` (an `LlmError`) when an `OUTPUT_RETRY_CODES` 400 survives its retry; `agents/harness.py` `_run()` catches it on a turn with tools and asks once more with the tools withdrawn and `FINAL`, the B-049 last-turn path; a rejection on a tool-free turn stays `failed`. The repair request offers no tools.
- Why this fix: the harness owns which tools a turn offers, and a turn without tools leaves the model no tool to answer through; it costs one request and counts against `max_turns`. Rejected: reading Groq's `failed_generation` as the answer (B-048: model text in an error path, provider-specific); more same-request retries (the B-048 retry repeated the failure in all 5 failed runs).
- Regression test: `tests/agents/test_harness.py::test_rejected_output_is_asked_again_without_tools`, `::test_groq_tool_use_failed_reaches_the_tool_free_retry` (real client, mock Groq 400), `::test_rejected_output_without_tools_fails`, `::test_one_repair_can_fix_the_answer` (repair offers no tools); `tests/core/test_llm.py::test_tool_use_failed_is_retried_once` (`OutputRejected` for the output codes only). Break-to-prove: 8 of 8 mutations caught (`results/21-more-agents/raw/mutations-b076.json`). Live: one PH04 run after the fix: two 400s, then the tool-free request answered `unclear`.
- Prevention: a turn that must answer offers no tools; provider output refusals are a typed error the harness can act on.

## B-077: agent calls streamed after run_finished

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module run API
- Found by: `tests/api/test_routes_runs.py::test_events_stream_steps_and_agent_calls_then_ends` (written first)
- Symptom: the event stream of a run with one agent call ended `run_finished`, `agent_call`: the agent call came after the end, so a client that stops at `run_finished` lost it.
- Root cause: the first `api/routes_runs.py` `stream()` merged `events.jsonl` with the `agent_call` lines of `audit.jsonl` by their `at` time; on Windows two writes in the same clock tick carry equal times, and the merge broke the tie by file, not by order of writing.
- Fix: `agents/recorder.py` `audit_event()` also appends each `agent_call` to `events.jsonl` (inside the same lock) when the run has one; `stream()` reads `events.jsonl` alone, in file order.
- Why this fix: one file written in order is the order; no timestamp comparison remains. Rejected: a sequence number across two files (two writers to keep in step).
- Regression test: `test_events_stream_steps_and_agent_calls_then_ends` asserts the exact kinds in order; break-to-prove removes the mirror in `audit_event` (`results/22-run-api/raw/mutations.json`).
- Prevention: progress has one append-only file per run (D76).

## B-078: CLI tests stubbed the step modules in cli.py after the order moved to sequence.py

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module run API
- Found by: full suite after `steps/sequence.py`
- Symptom: `tests/steps/test_s3_risks.py::test_cli_run_runs_s3_and_fails_when_it_is_not_ok` and `tests/steps/test_s4_prioritise.py::test_cli_run_runs_s4_after_s3...` ran the real scanners and failed: their stubs no longer replaced anything.
- Root cause: both tests patched `guardian.cli.s1_intake` and friends; `cli.cmd_run` now calls `sequence.run_all`, which imports the step modules itself.
- Fix: the tests patch `sequence.<module>` and hand `sequence.workspace.new_run` a run under `tmp_path`.
- Why this fix: patch where the name is looked up. Same class as B-053.
- Regression test: the two tests themselves, passing with stubs and failing when `sequence.s3_risks` is not patched (a real scan of a tmp folder returns no snapshot).
- Prevention: tests stub the module that calls, found by searching for the patched name after a move.

## B-079: runs from before events.jsonl showed no counts

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: browser check of the Home and run pages on the stored goof runs (`results/23-frontend/screens/01-home.png`, first version)
- Symptom: every finished older run read "no results yet" on Home, and its step ledger said "Recorded in run.json" with no numbers, although each step file holds them.
- Root cause: `api/routes_runs.py` `summary()` took counts and summaries only from `step_finished` events; runs made before D76 have no `events.jsonl`, so `run.json` statuses were all it had.
- Fix: `steps/sequence.py` `describe(step, result)` makes the counts and summary from a step result; `run_all` uses it for events and `summary()` uses it (`_described`, cached by file time) for any step without an event. An unreadable step file gives nothing rather than a guess.
- Why this fix: one function for both paths, so an older run reads exactly as a new one would. Rejected: rewriting old runs (run folders are written once).
- Regression test: `tests/api/test_routes_runs.py::test_run_without_events_file_reads_as_finished_from_run_json` (counts and summary of an empty s2, an invalid s8 file skipped); break-to-prove disables the fill and makes the invalid file raise.
- Prevention: views read results through the same code that produced their events.

## B-080: pages overflowed at 360px and the top bar filled short pages

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: browser check at a 360 CSS pixel viewport (`results/23-frontend/screens/14-mobile-overview.png`)
- Symptom: at 360px the run page was cut off on the right (target, ledger text, nav); on a page shorter than the window the top bar took half the height.
- Root cause: `frontend/src/pages/pages.module.css` `.page`, `.stack` and `.runHead` were grids with an implicit `auto` column, whose minimum is the content's minimum, so the line diagram's 69rem track widened the whole page; `components/Shell.module.css` `.frame` under 860px had `min-height: 100vh` and two implicit rows, which share the spare height.
- Fix: `grid-template-columns: minmax(0, 1fr)` on those grids (the line scrolls inside its own box); `grid-template-rows: auto 1fr` on the narrow frame; nav icons hidden under 420px so the three labelled links fit.
- Why this fix: the overflow belongs to the one wide element, which already scrolls.
- Regression test: screenshots 14 and 15 at 360 CSS pixels (504px window at device scale 1.4, since headless windows are at least about 500px wide).
- Prevention: grids that hold wide children set `minmax(0, 1fr)`; every page is checked at 360px.

## B-081: preflight listed model sends when every agent cap was 0

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module run API
- Found by: the goof run through the API with all agent caps at 0
- Symptom: `GET /api/preflight` said findings would go to `api.groq.com` for a configuration that makes no agent call.
- Root cause: `api/routes_runs.py` `preflight()` listed a send for every model role with a key, without looking at `triage_top_n`, `inspect_max` and `review_max`.
- Fix: model sends are listed only when at least one of those caps is above 0.
- Why this fix: preflight must say what will happen; over-stating a send is safe but wrong.
- Regression test: `tests/api/test_routes_runs.py::test_preflight_lists_fetches_and_sends_without_fetching` (caps at 0: only the registry send); break-to-prove removes the check.
- Prevention: preflight reads every setting that turns a send off.

## B-082: a step recorded not_run showed "needs a look" on the run line

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: browser check of the goof run (`results/23-frontend/screens/02-overview.png`, first version)
- Symptom: s6, recorded `not_run` while it waits for Gate A2, was drawn amber with "needs a look".
- Root cause: `frontend/src/lib/flow.ts` `stepState()` mapped every status but ok and failed to `warn`.
- Fix: `not_run` maps to a new `skipped` state, drawn idle and dashed with the words "not run".
- Why this fix: not_run is a known, stated outcome, not a warning; inconclusive stays `warn`.
- Regression test: `frontend/src/lib/flow.test.ts` ("opens A1 only once the run finished with plans": s6 not_run reads `skipped`).
- Prevention: each step status has its own station state.

## B-083: the inventory tree rendered every level inside closed disclosures

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: ponytail-review of the frontend diff
- Symptom: opening the inventory page built the whole tree below every direct dependency at once. On a dependency graph where many packages share subtrees (goof: 987 components, 1,649 edges), a package reached by several branches was rendered once per branch, so the work grows with the number of paths, not components.
- Root cause: `frontend/src/pages/Inventory.tsx` `Node` rendered its `Kids` inside `<details>` whether or not it was open; a closed `<details>` still mounts its children.
- Fix: each node keeps its open state from `onToggle` and renders its children only while open; repeats on one branch still stop at "repeat".
- Why this fix: only what the reader opens is built, a handful of levels at a time.
- Regression test: none automated (no component test harness in phase 7); checked in the browser on goof (`results/23-frontend/screens/03-inventory.png`).
- Prevention: disclosures render their contents lazily.

## B-084: a step rerun after the run kept its old status in the run summary

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module run API
- Found by: ponytail-review of the run API diff
- Symptom: after `guardian step s6` stored a verdict for a run started through the API, `GET /api/runs/<id>` still showed s6 `not_run` with "waiting for Gate A2".
- Root cause: `api/routes_runs.py` `summary()` let each `step_finished` event override run.json, and a later `guardian step s6` updates run.json and steps/s6.json but not events.jsonl.
- Fix: where run.json and the last event disagree, run.json wins and the counts and summary come from the step file.
- Why this fix: run.json is written by every way a step runs; events describe the run as it went.
- Regression test: `tests/api/test_routes_runs.py::test_step_rerun_after_the_run_reads_from_run_json`; break-to-prove removes the check.
- Prevention: a summary prefers the record every writer updates. Live pages of such a run still show the event history; the Gate B and s7 module, which runs s6 from the API, appends its events.

## B-085: the plans list stopped at 120 plans without saying so

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: ponytail-review of the frontend diff
- Symptom: a run with more than 120 plans in a view showed the first 120 and nothing about the rest.
- Root cause: `frontend/src/pages/Plans.tsx` sliced the list for speed and gave no count.
- Fix: a line under the list names how many are shown of how many, and how to reach the rest.
- Why this fix: every number on screen is true; a hidden cut is a fake total.
- Regression test: none automated; the vulnerability and ranked-finding tables already state their cut the same way.
- Prevention: every capped list says it is capped.

## B-086: two run API tests passed with their checks removed

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module run API
- Found by: break-to-prove (`results/22-run-api/raw/mutations.json`)
- Symptom: with `run.raw_path` replaced by a plain join, `test_evidence_raw_and_report_files` still passed; with the `STEP` check removed, `test_step_file_returned_as_stored` still passed; with the evidence id format check removed, the evidence test still passed.
- Root cause: the raw test's `..%2Frun.json` pointed at a file the fixture never wrote, so a 404 came from "missing", not from the jail; a step name with a slash never reaches the route, and no other JSON file sat in `steps/`; the evidence id is only compared for equality with stored ids, so its format check in `api/routes_runs.py` `get_evidence()` changed nothing.
- Fix: the raw test writes `run.json` one level above `raw/`; the step test plants `steps/notes.json` and expects 404 for `/steps/notes`; the evidence format check and its `EVIDENCE` pattern are removed.
- Why this fix: a test must point at a file that exists for a jail to be what stops it; code with no effect is deleted, not kept untested.
- Regression test: the two tests as tightened; 17 of 17 mutations caught.
- Prevention: path checks are tested against a real file outside the allowed folder.

## B-087: the next-action link on the run page had no focus ring

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: manual run (Playwright keyboard pass: Tab through the run page, read the focused element's computed style)
- Symptom: Tab reached "Open the change set" in the dark next-action band with `box-shadow: none` and `outline: none`; every other stop showed the ring.
- Root cause: `.next a { box-shadow: none; }` in `frontend/src/pages/pages.module.css` removed the button shadow, and with it the `:focus-visible` ring from `styles/base.css`, which is a box-shadow of lower specificity.
- Fix: the rule applies only to `.next a:not(:focus-visible)`; `.next a:focus-visible` draws the ring in the rail ink, since the accent ring is lost on the dark band.
- Why this fix: the ring stays one mechanism (box-shadow) and the band keeps its flat button; an outline would differ from every other focus state.
- Regression test: `scripts/ui_check.py` Tab walk reports "no focus ring on 'Review plans'" with the old rule and 0 problems with the fix.
- Prevention: `scripts/ui_check.py` runs before a UI commit; a rule that sets `box-shadow` on a focusable element excludes `:focus-visible`.

## B-088: inventory tree rows, the skip link and the narrowest filter button were under 44px

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: manual run (Playwright size check on every visible control at 360px)
- Symptom: inventory `summary` rows 32px tall (92 on goof), the skip link 39px tall, the "All" filter button 40 to 41px wide; frontend.md asks 44 by 44.
- Root cause: `.tree summary` and `.leaf` set `min-height: 32px`; `.skip` sized by padding only; `.segmented button` had a minimum height and no minimum width (`pages.module.css`, `Shell.module.css`).
- Fix: tree rows and the skip link use `min-height: var(--target)`; segmented buttons also `min-width: var(--target)`.
- Why this fix: the target token is the one source of the 44px rule; stacked tree rows cannot borrow an invisible hit area without overlapping their neighbours.
- Regression test: `scripts/ui_check.py` size check: 92 problems before, 0 after, on run `20261208T082011Z-329e`.
- Prevention: every control size comes from `--target` or an `::after` hit area; `scripts/ui_check.py` counts both.

## B-089: keyboard focus fell to the page body after a decision at Gate A1

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: manual run (Playwright keyboard pass: Enter on Approve, then read `document.activeElement`)
- Symptom: after Approve under "Undecided", the decided plan left the list and focus moved to `body`; the next Tab started from the top of the page, 21 stops before the name field.
- Root cause: `Plans` in `frontend/src/pages/Plans.tsx` re-renders the filtered list after `reloadGates()` with no focus handling, and the focused button is unmounted with its plan.
- Fix: `PlanItem.onDecided` records the plan's list position; an effect on `ctx.gates` focuses the `summary` now at that position (the next plan, or the last one).
- Why this fix: focus stays where the reviewer was working; keeping decided plans in the "Undecided" view would show a wrong list.
- Regression test: the keyboard pass reads `['summary', 'P0058 mongoose ...']` after the decision with the fix and `['body', ...]` with the focus call removed.
- Prevention: any list that drops the focused item on an action moves focus to its neighbour.

## B-090: relock notes named the repository root as "."

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7 (in module sandbox, phase 5), while reading the Gate A2 page
- Found by: manual run (Playwright click-through, `screens/24-a2-set.png`)
- Symptom: the set's relock note read `.: Docker not installed`, and the set notes `npm relock not_run: .: Docker not installed`.
- Root cause: `refresh_lock()` in `guardian/packages/npm/sandbox.py` prefixed the note with the folder from `PurePosixPath(...).parent`, which is `.` for a root `package.json`.
- Fix: the note names `repository root` for the root folder and the folder path otherwise; the log keeps `[.]`.
- Why this fix: the note is read by a person at Gate A2; the folder value itself is still right for the workdir.
- Regression test: `test_relock_without_docker_is_not_run`, `test_relock_failure_is_failed_with_the_folder`, `test_without_docker_the_set_lockfile_is_not_prepared_and_cannot_be_approved` (all expect `repository root: ...`; they fail on the old text).
- Prevention: text shown to a reviewer never uses `.` for a folder.

## B-091: the run line clipped its last label at 1440px and hid the current station at 360px

- Status: fixed (2026-12-08)
- Found: 2026-12-08, phase 7, module frontend
- Found by: manual run (Playwright screenshots `27-run-live.png`, `15-mobile-plans-light.png`)
- Symptom: at 1440px the Report station's "not reached" was cut at the header edge; at 360px a step page showed Intake to Risks while the current station (Plans) sat off screen; a long commit hash in the activity log ran past its card.
- Root cause: `.line` in `LineDiagram.module.css` had `min-width: 69rem`, 26px more than the header's inner width beside the rail; `LineDiagram` never scrolled its own box; `.log` rows had no wrap rule for unbroken text.
- Fix: stations at `minmax(5.5rem, 1fr)` (66rem), 4.75rem in the compact line; an effect on the route centres the current station in the line's scroll box; `.log li > span` wraps anywhere.
- Why this fix: the line keeps one row of stations at every width and scrolls inside itself (B-080); scrolling the box, not the page, leaves the reader's place alone.
- Regression test: `scripts/ui_check.py` overflow check at 360 and 1440 (page-wide), and the retaken screenshots; the in-box scroll position is checked by screenshot only.
- Prevention: screenshots at 360 and 1440 for any change to the run header.
