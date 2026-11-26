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

## Module: fixtures (2026-11-27)

Contents: nine fixture repos in `tests/fixtures/repos/` (37 files), the builder `tests/fixtures/build.py`, known answers in `tests/expected/<fixture>.toml`, `tests/contract/test_fixtures.py`, `workspace.remove_tree()` with `tests/core/test_workspace.py`; pytest `norecursedirs` and `--basetemp=.cache/pytest` in `pyproject.toml`.

### How the known answers were made

- Components and lines: read from the fixture files (`package-lock.json` entry lines, manifest lines).
- npm `integrity` and `resolved` values: npm registry metadata (`registry.npmjs.org/<name>/<version>`), 2026-11-27.
- Advisories: OSV API `POST https://api.osv.dev/v1/query` per package and version, 2026-11-27; each entry cites `https://osv.dev/vulnerability/<id>`. GHSA and GO ids are listed with their CVE aliases.
- Planted secrets: placeholders in the fixture files; values are generated by `fake_secrets()` at build time and never written to a committed file.
- Syft behaviour expectations (unpinned entry dropped, Go without edges, Maven direct unknown): DESIGN.md section 3 Task 1; confirmed or corrected by the tool probe module.

| Fixture | Manifests | Components | Edges | Advisories (OSV, 2026-11-27) | Other |
|---|---|---|---|---|---|
| npm-app | 2 | 5 (1 dev, 1 transitive) | 1 (debug -> ms) | 13 | |
| python-app | 1 | 2 | | 18 | 1 gap (`flask>=2.0`) |
| python-pyproject-app | 1 | 1 | | 6 | 1 gap (`click>=8.0`) |
| go-app | 1 | 1 | 0 | 8 | |
| mixed-app | 3 | 2 | | 9 | 5 Dockerfile and CI signals |
| maven-app | 1 | 1 (direct unknown) | | 8 | 1 KEV (CVE-2021-44228) |
| unknown-lang | 0 | 0 | | 0 | |
| planted-secrets | | | | | 7 planted secrets (HEAD, test file, Dockerfile, workflow, .env, history-only key, commit message), 4 commits |
| hostile-config | 2 | 2 | | 14 | 3 planted secrets, 10 hostile configs |

### Tests

`uv run pytest`: 62 passed (16 new).

### Break-to-prove

| Mutation | Test | Result |
|---|---|---|
| commit message placeholder not filled | `test_planted_secrets_land_where_expected` | fails (good) |
| history-only file not deleted | `test_planted_secrets_land_where_expected` | fails (good) |
| secret generator not deterministic | `test_build_is_deterministic` | fails (good) |
| `.gitleaksignore` fingerprints the wrong line | `test_hostile_config_plants_every_tool_config` | fails (good) |
| a literal AWS-shaped key in a fixture file | `test_no_literal_secret_is_committed` | fails (good) |
| `package.json` and lockfile root disagree | `test_npm_direct_deps_agree_between_manifest_and_lockfile` | fails (good) |
| expected `lock_line` off by one | `test_expected_lock_lines_point_at_the_lockfile_entry` | fails (good) |
| a real host in `pip.conf` | `test_hosts_in_fixtures_use_invalid_domain` | fails (good) |
| an expected entry with an empty source | `test_every_expected_value_names_its_source` | fails (good) |
| builder destination guard removed | `test_build_refuses_a_destination_outside_the_cache` | fails (good) |
| `remove_tree` without the read-only handler | `test_remove_tree_deletes_read_only_files`, `test_rebuild_over_an_existing_fixture` | fail (good) |

### Static checks

`uv run ruff check`: passed (now also covers `tests/fixtures/build.py`; only `tests/fixtures/repos/` is excluded). `uv run ruff format --check`: passed. `uv run mypy guardian/ scripts/`: no issues in 9 source files.

### Review

`ponytail-review`: builder deleted any destination (fixed: only under `.cache/`, test added); duplicate git helper in the test removed. Break-to-prove found B-005.

### End-to-end result

No command takes a repository yet. `results/03-fixtures/summary.md`.

## Module: tool probe (2026-11-27)

Contents: `config/tools/` (syft.yaml, grype.yaml, osv-scanner.toml, gitleaks.toml), `scripts/probe_tools.py`, recorded output in `tests/fixtures/tool-output/<tool>-<version>/` and `probe.json`, `tests/contract/test_tool_output.py`, `docs/SAFETY.md`, hostile `.gitignore` in `hostile-config` (stored as `_gitignore`), shared test helpers (`build.expected`, `build.SECRET_SHAPES`, `tests.contract.load_script`), mypy over `scripts/` and the fixture builder.

### Commands

```
uv run python scripts/probe_tools.py            # stages db, syft, grype, osv, gitleaks on all 9 fixtures
uv run python scripts/probe_tools.py gitleaks   # one stage
uv run python scripts/probe_tools.py --target <github url> --ref <commit> --out results/04-tool-probe/raw
```

Databases (2026-11-27): Grype v6.1.10 built 2026-11-26T06:22:34Z, 3.65 GB; OSV offline npm 212 MB, PyPI 37 MB, Go 13 MB, Maven 10 MB. Both in `.cache/db/2026-11-27/`.

### Phase 0 "done when"

| Check | Expected | Actual | Result |
|---|---|---|---|
| Every section 17 item answered in `docs/SAFETY.md` | 14 rows answered or marked with the phase that answers them | 10 answered from the probe and public pages; `npm ci` mismatch and `.npmrc` relock need Docker (phase 5); structured output per provider is phase 4 by the table itself; all marked `open` with phase | PASS (items needing Docker or live models are open by design) |
| Config sweep: each tool ignores repo config | planted findings found on `hostile-config` with our config; repo config shown to hide them | Syft: lodash and requests found despite `.syft.yaml` exclude-all. Grype: `GHSA-jf85-cpcp-j695` found; with the repo's `.grype.yaml` it is hidden. OSV-Scanner: lodash and requests found; repo `osv-scanner.toml` hides both (exit 0); repo `.gitignore` hides every manifest without `--no-ignore` (exit 128, B-007). Gitleaks: 3 of 3 secrets found; repo `.gitleaks.toml` hides all, `.gitleaksignore` hides the token, `gitleaks:allow` hides the AWS key | PASS |
| Each output checked against `tests/expected/` | every expected component, edge and advisory reported, nothing unexplained | all match except named tool gaps: Syft does not read PEP 621 `pyproject.toml`; no dev root edge from Syft; OSV-Scanner invents `flask 2.0` (B-009) | PASS (gaps recorded and tested) |

### Tests

`uv run pytest`: 101 passed. New: `tests/contract/test_tool_output.py` (inventory, edges, advisories per scanner, config sweep per tool, no secret or local path in output, OSV gaps, probe arguments).

### Break-to-prove

| Mutation | Test | Result |
|---|---|---|
| known Syft gap removed from the list | `test_syft_inventory_matches_known_answers` | fails (good) |
| known missing dev edge removed | `test_syft_edges_match_known_answers` | fails (good) |
| expected root purl changed | `test_syft_inventory_matches_known_answers` | fails (good) |
| extra artifact added to Syft output | `test_syft_inventory_matches_known_answers` | fails (good) |
| expected advisory id changed (CVE alias kept) | `test_both_scanners_report_every_expected_advisory` | first passed (B-010); after the fix, fails (good) |
| lodash advisory removed from Grype output | `test_grype_ignores_hostile_repo_config_and_the_threat_is_real` | fails (good) |
| lodash renamed in OSV output | `test_osv_ignores_hostile_repo_config_and_the_threat_is_real` | fails (good) |
| repo `.gitignore` shown not to hide | `test_osv_no_ignore_defeats_hostile_gitignore` | fails (good) |
| invented version changed | `test_osv_invents_a_version_for_an_unpinned_requirement` | fails (good) |
| token rule renamed in Gitleaks output | `test_gitleaks_our_way_finds_every_planted_secret_in_hostile_config` | fails (good) |
| history-only key rule renamed | `test_gitleaks_finds_planted_secrets_in_history` | fails (good) |
| `.gitleaksignore` shown not to hide the token | `test_gitleaks_repo_controls_would_hide_secrets` | fails (good) |
| AWS-shaped string added to CycloneDX output | `test_no_secret_or_local_path_in_recorded_output` | fails (good) |
| old `probe.json` with a drive-less local path | `test_no_secret_or_local_path_in_recorded_output` | fails (good, B-012) |
| default stages dropped | `test_probe_runs_every_stage_by_default` | fails (good) |

### Static checks

`uv run ruff check`: passed. `uv run ruff format --check`: passed. `uv run mypy`: no issues in 11 source files (`guardian/`, `scripts/`, `tests/fixtures/build.py`).

### Review and cleanup

- Bugs found and fixed in this module: B-007 (OSV `.gitignore`), B-008 (argparse on 3.11), B-010 (weak advisory test), B-011 (made-up output file), B-012 (local path leak). B-009 is open for phase 2a.
- Dead and duplicate code: `globals()` stage lookup replaced by a typed table; duplicate `expected()` helper, script loader and secret-shape regex merged into one place each. AST scan: no duplicate function bodies.
- Leakage: our Gitleaks over the full git history and all 141 files to be committed: 0 findings. Text scan for local paths, user names, private-notes terms and e-mail addresses: one leak (B-012), fixed; remaining e-mail addresses are public advisory contacts inside vulnerability records.
- Comments shortened to the "Concise and specific" rule.

### End-to-end result

`results/04-tool-probe/summary.md`: nodejs-goof at the pinned commit, 55 s. Syft 1,067 components (981 unique npm name@version = 980 lockfile entries + root); Grype and OSV-Scanner both report the same 229 advisory ids (0 one-sided); Gitleaks 0 findings by three routes. Exit codes: syft 0, grype 0, osv 1 (advisories found), gitleaks 0.
