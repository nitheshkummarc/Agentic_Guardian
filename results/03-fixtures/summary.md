# Result 03: fixtures

- **Module:** fixtures (phase 0)
- **Date:** 2026-11-27
- **Command:** `uv run pytest tests/contract/test_fixtures.py` (builds all nine fixtures into git repos under `.cache/pytest/`)
- **Target:** none. The fixtures are local; the first end-to-end run on the test target comes with s1 (phase 1).
- **Run id:** none
- **Advisory data:** OSV API, 2026-11-27

## Key counts

- Fixture repos: 9 (all named in DESIGN.md section 11), 37 committed files, each built into a git repo with a fixed commit id.
- Known answers: 9 manifests, 14 components, 1 edge, 76 advisory entries, 10 planted fake secrets, 5 Dockerfile and CI signals, 10 hostile configs, 2 coverage gaps, 1 KEV entry.
- Literal secrets committed: 0 (checked by `test_no_literal_secret_is_committed`).
- Tests: 62 passed.

## Change against the previous result (02-doctor)

No overlap: 02 checked the machine; 03 adds test data. Tool versions unchanged.
