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
