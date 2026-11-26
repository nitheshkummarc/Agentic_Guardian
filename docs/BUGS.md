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

## Entries

None yet.
