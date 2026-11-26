# Result 08: contract tests

- **Module:** contract tests (phase 1)
- **Date:** 2026-11-27
- **Command:** `uv run pytest tests/contract`, the phase 1 "done when" run over all 9 fixtures, and `uv run guardian run https://github.com/snyk-labs/nodejs-goof --ref add14ba59e98240d9e00a235dd7d42cd61ae9912 --consent-by Owner`
- **Target:** https://github.com/snyk-labs/nodejs-goof at `add14ba59e98240d9e00a235dd7d42cd61ae9912`
- **Run id:** `20261126T204728Z-0c78`

## Key counts

| What | Result |
|---|---|
| Contract tests | all pass; `test_every_package` skipped (no plugin folders) |
| Fixtures with an SBOM and no plugin folders | 9 of 9 |
| Target: components / edges | 987 / 3,213 |

## Change against the previous result (07-s2-inventory)

Target counts unchanged after B-018 (every plugin's inventory hook is now called; with no plugins nothing changes).
