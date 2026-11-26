# Result 02: doctor

- **Module:** doctor (phase 0)
- **Date:** 2026-11-27
- **Command:** `uv run guardian doctor`
- **Target:** none. `guardian doctor` checks the machine, not a repository; the first end-to-end run on the test target comes with s1 (phase 1).
- **Run id:** none
- **Tool versions:** syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (all reported ok); git 2.55.0; Python 3.11.6

## Key counts

- Checks: 7 run, 6 passed, 1 failed (`docker`: not installed). Exit code 1.
- Images pinned: 2 (`node:22-bookworm-slim`, `python:3.11-slim-bookworm`, linux/amd64 by digest); pulls not attempted because Docker is missing (fail fast).
- Tests: 46 passed.

## Change against the previous result (01-tools)

Same four scanner versions, all still ok. New: Python, git and Docker checks; Docker missing is expected until the owner installs it before phase 5.

`raw/doctor.txt` (git-ignored) holds the full output.
