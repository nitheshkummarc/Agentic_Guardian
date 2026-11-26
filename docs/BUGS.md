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
| B-009 | open | 0 | tool probe | OSV-Scanner reports a lower-bound version for an unpinned requirement as if installed |
| B-010 | fixed | 0 | tool probe | Advisory test passed with a wrong advisory id because it accepted any CVE alias match |
| B-011 | fixed | 0 | tool probe | Probe saved a made-up `{}` as OSV-Scanner output when the tool wrote nothing |
| B-012 | fixed | 0 | tool probe | A local path leaked into `probe.json`: OSV-Scanner prints paths without the drive letter |
| B-013 | fixed | 1 | core foundation | Symlink protection applied only to the clone, not to the later checkout of a ref |
| B-014 | fixed | 1 | core foundation | Two tests could not fail: the symlink test on Windows and the bad-purl test |
| B-015 | fixed | 1 | s1 intake | Four s1 behaviours had no failing test (.git walked, history note, zip commit, run.json status) |
| B-016 | fixed | 1 | s2 inventory | Different GitHub Actions in one repo merged into one component: purl subpath dropped |
| B-017 | fixed | 1 | s2 inventory | Nothing tested that the Syft wrapper refuses to overwrite raw output |
| B-018 | fixed | 1 | contract tests | A plugin for an ecosystem Syft does not know was never asked for its inventory |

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

- Status: open (fix in phase 2a, module vulnerability scan)
- Found: 2026-11-27, phase 0, module tool probe
- Found by: tool probe, comparing recorded output with `tests/expected/python-app.toml`
- Symptom: for `flask>=2.0` in `requirements.txt`, OSV-Scanner 2.7.1 reports package `flask` version `2.0` with 3 advisories. Syft 1.57.2 drops the entry; the expected answer is a coverage gap (no exact version).
- Root cause: wrong assumption that every scanner version is a fact. OSV-Scanner's requirements extractor takes the lower bound of a range as the version. Design rule 3 ("unknown stays unknown") is broken if s3 takes it as is.
- Fix (planned): s3 marks an OSV-Scanner finding whose component has no exact pin in the manifest or lockfile as "version assumed by the scanner (range lower bound)", keeps it visible, and never scores it as a confirmed installed version. Regression test in phase 2a.
- Why this fix: dropping the finding would hide a possible risk; trusting it would state a guess as fact.
- Regression test: `tests/contract/test_tool_output.py::test_osv_invents_a_version_for_an_unpinned_requirement` records the behaviour now; the s3 test comes with the fix.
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
