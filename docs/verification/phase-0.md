# Phase 0 verification record

Phase 0 builds `tools.lock` and setup, `guardian doctor`, the fixture repos and the tool probe (DESIGN.md section 12). Phase "done when": every item in the section 17 table answered in `docs/SAFETY.md`; the config sweep shows each tool ignores repo config. This record is written per module and completed at the end of the phase.

Environment: Windows 11, Python 3.11.6, uv 0.13.7, git 2.55. Docker not installed.

## Module: tools (2026-11-27)

Contents: `pyproject.toml`, `uv.lock`, `requirements.txt`, `tools/tools.lock`, `guardian/core/workspace.py`, `guardian/core/proc.py`, `guardian/core/http.py`, `guardian/core/binaries.py`, `scripts/setup_tools.py`, tests in `tests/core/` and `tests/contract/test_tools_lock.py`.

### Pinned tools

Versions are the latest GitHub releases on 2026-11-27. Each SHA-256 in `tools/tools.lock` was copied from the project's own checksum file (URL in the `checksums` key of each entry).

| Tool | Version | Windows asset SHA-256 (from the release checksum file) |
|---|---|---|
| syft | 1.57.2 | `0a10e03f...2b3a` (zip) |
| grype | 0.122.1 | `24e19d63...043a` (zip) |
| osv-scanner | 2.7.1 | `7121dcf4...5800` (raw exe) |
| gitleaks | 8.30.1 | `d29144de...fc4e` (zip) |

### Checks

| Check | Expected | Actual | Result |
|---|---|---|---|
| Probe: GitHub release download path | direct download | `302` to `release-assets.githubusercontent.com` (B-001, D55) | design changed, owner decision |
| `uv run python scripts/setup_tools.py` (first run) | 4 tools installed, hashes match | `gitleaks 8.30.1 installed at tools\bin\gitleaks.exe`, same for grype 0.122.1, osv-scanner 2.7.1, syft 1.57.2; exit 0; 2m13s | PASS |
| Same command again | nothing downloaded | `... already installed` for all four; exit 0 | PASS |
| `sha256sum tools/bin/osv-scanner.exe` (raw asset) | equals `tools.lock` | `7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800` | PASS |
| `binaries.check(load_lock())` | each binary reports its pinned version | `gitleaks 8.30.1 ok=True`, `grype 0.122.1 ok=True`, `osv-scanner 2.7.1 ok=True`, `syft 1.57.2 ok=True` | PASS |
| `.cache/proc/` after the test suite | empty (scratch dirs removed) | 0 entries | PASS |
| `.cache/downloads/` after setup | empty (archives removed after extraction) | 0 entries | PASS |
| Files outside the workspace | none created | binaries in `tools/bin/`, uv cache in `.cache/uv/`, scratch in `.cache/proc/` | PASS |

### Tests

`uv run pytest`: 38 passed.

| File | Promise |
|---|---|
| `tests/core/test_http.py` | non-allow-listed host refused before I/O; https only (also on redirect); cross-host redirect refused by default even to an allowed host; same-host redirect followed; mapped redirect followed, other targets refused; redirect loop stops; size cap on declared and streamed length; bad Content-Length refused; 4xx is an error; failed download leaves no file |
| `tests/core/test_proc.py` | parent variables (tokens, `SYFT_*`, `GRYPE_*`) not inherited; explicit env passed; child runs in an empty dir under the workspace that is also HOME, XDG, APPDATA and TEMP, removed after; no shell; timeout reported; missing binary reported; stdout kept as bytes; cleanup failure never hides the result |
| `tests/core/test_binaries.py` | platform keys; lock parsing; bad hash refused; PATH never searched; version parsing; missing and mismatched versions reported |
| `tests/contract/test_tools_lock.py` | the lock pins exactly Syft, Grype, OSV-Scanner, Gitleaks; every tool has all four platforms from its own release; extraction takes only the named top-level binary (path traversal ignored) from zip and tar.gz; raw asset copied; missing binary is an error; SHA-256 mismatch installs nothing; `requirements.txt` matches `uv.lock` |

### Break-to-prove

Each mutation was applied alone, the named test run, the file restored (script in the session scratchpad).

| Mutation | Test | Result |
|---|---|---|
| `http._open`: cross-host check replaced by `False` | `test_refuses_cross_host_redirect_by_default` | fails (good) |
| `http._check_url`: allow-list check removed | `test_refuses_host_not_on_allow_list` | fails (good) |
| `http._capped`: cap check removed | `test_size_cap_on_streamed_body` | fails (good) |
| `proc.clean_env`: inherits `os.environ` | `test_secret_variables_are_not_inherited` | fails (good) |
| `proc.run`: no scratch cwd | `test_runs_in_empty_dir_inside_workspace_with_home_there` | fails (good) |
| `binaries.find`: falls back to PATH | `test_find_only_looks_in_bin_dir` | fails (good) |
| `setup_tools.install`: hash compare removed | `test_install_refuses_hash_mismatch` | fails (good) |
| `setup_tools.extract_binary`: matches any name ending in the binary name | `test_extract_takes_only_the_named_binary` | fails (good) |
| `requirements.txt`: `httpx==0.28.0` | `test_requirements_txt_matches_uv_lock` | fails (good) |
| B-002 fix reverted | `test_bad_content_length_is_refused` | fails with ValueError (good) |
| B-003 fix reverted | `test_cleanup_failure_never_hides_the_result` | fails (good) |

### Static checks

| Command | Result |
|---|---|
| `uv run ruff check` | All checks passed |
| `uv run ruff format --check` | all files formatted |
| `uv run mypy guardian/ scripts/` | Success: no issues found in 7 source files |

### Review

`ponytail-review` on the module diff: 4 findings, all fixed: B-002 (bad Content-Length), B-003 (cleanup could hide a result), unused `cwd` parameter in `proc.run` removed (it allowed a non-empty working dir), one dead test condition removed.

### End-to-end result

No command takes a repository yet (s1 arrives in phase 1). The module's result is the installed, verified toolset: `results/01-tools/summary.md`.

## Module: doctor (2026-11-27)

Contents: `[images]` in `tools/tools.lock`, `binaries.load_images()`, `guardian/core/sandbox.py` (Docker checks), `guardian/cli.py` (`guardian doctor`), `tests/core/test_doctor.py`, image tests in `tests/core/test_binaries.py` and `tests/contract/test_tools_lock.py`.

### Pinned images (D56)

Digests read from the Docker Hub registry API (`registry-1.docker.io/v2/library/<name>/manifests/<tag>`) on 2026-11-27; the linux/amd64 manifest digest is pinned.

| Plugin | Ref | linux/amd64 digest | Index digest at that time |
|---|---|---|---|
| npm | `docker.io/library/node:22-bookworm-slim` | `sha256:d20a7b8b...4851` | `sha256:be979e55...d6eb` |
| python | `docker.io/library/python:3.11-slim-bookworm` | `sha256:0f6686dd...4898` | `sha256:ef56ae98...62d1` |

### Checks

| Check | Expected | Actual | Result |
|---|---|---|---|
| `uv run guardian doctor` on this machine (no Docker) | python, git, 4 scanners ok; docker reported missing with a clear message; exit 1; no pull attempted | `ok python 3.11.6`, `ok git 2.55.0`, `ok gitleaks 8.30.1 (pinned 8.30.1)`, `ok grype 0.122.1`, `ok osv-scanner 2.7.1`, `ok syft 1.57.2`, `FAIL docker docker not found on PATH; install Docker Desktop (WSL 2) or Docker Engine`, `6 of 7 checks passed; failed: docker`, exit 1 | PASS |
| Daemon down, permission denied, pull by digest, failed pull | each reported; stops before pulls when the daemon fails | scripted docker CLI in `tests/core/test_doctor.py` | PASS |
| Live daemon and real pulls | images pull by `ref@digest` | not run: Docker not installed (owner installs before phase 5) | not_run |

### Tests

`uv run pytest`: 46 passed (8 new).

### Break-to-prove

| Mutation | Test | Result |
|---|---|---|
| `docker_checks`: no early return when docker is missing | `test_docker_missing_fails_fast` | fails (good) |
| daemon failure appended instead of returned | `test_daemon_down_stops_before_pulls` | fails (good) |
| permission branch removed | `test_permission_denied_is_named` | first passed (B-004); after the test fix, fails (good) |
| pull by tag instead of `ref@digest` | `test_pulls_each_image_by_digest_for_its_platform` | fails (good) |
| failed pull reported as ok | `test_failed_pull_is_reported` | fails (good) |
| `cmd_doctor` always returns 0 | `test_cli_doctor_exit_code` | fails (good) |
| `load_images` digest check removed | `test_load_images_refuses_missing_digest` | fails (good) |

### Static checks

`uv run ruff check`: passed. `uv run ruff format --check`: passed. `uv run mypy guardian/ scripts/`: no issues in 9 source files.

### Review

`ponytail-review`: no must-fix finding. Not checked: the clean HOME hides `~/.docker/config.json`, so a setup that reaches the daemon only through a non-default Docker context could be reported as "not running". Re-check with Docker installed before phase 5.

### End-to-end result

`results/02-doctor/summary.md`.
