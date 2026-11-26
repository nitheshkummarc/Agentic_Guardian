# Code map

Every file in `guardian/` and `scripts/`, and every function, class and hook in them. Check here before writing a new function; reuse what exists. The purpose line matches the docstring.

Status: `planned` or `done`.

## guardian/core/workspace.py

Workspace paths: the project root and the `.cache/` folders every module writes under (D54).

| Name | Purpose | Status |
|---|---|---|
| `ROOT` | The workspace root (`supply-guardian/`) | done |
| `cache_dir(*parts) -> Path` | Return ROOT/.cache/<parts>, creating it if missing | done |
| `remove_tree(path)` | Delete path and everything under it, including read-only files such as git objects; missing is fine | done |

## guardian/core/proc.py

Run a subprocess with no shell, a timeout, a clean environment and an empty working dir and HOME.

| Name | Purpose | Status |
|---|---|---|
| `ProcResult` | Outcome of one subprocess run: exit code (None if it never finished), raw stdout bytes, stderr text | done |
| `clean_env(home, extra) -> dict` | Return a minimal environment: OS essentials, every home variable set to home, then extra | done |
| `run(argv, *, timeout_s, env) -> ProcResult` | Run argv without a shell in a fresh empty dir under .cache/proc/ (also HOME); return a ProcResult | done |
| `_text(data) -> str` | Decode stderr bytes for messages; undecodable bytes are replaced | done |
| `_since(start) -> float` | Seconds since start, rounded to milliseconds | done |

## guardian/core/http.py

HTTP on httpx: host allow-list, https only, no cross-host redirects, size caps, timeouts.

| Name | Purpose | Status |
|---|---|---|
| `HttpError` | A request refused by policy or failed: host, scheme, redirect, size cap, status or transport | done |
| `get_bytes(url, *, allowed_hosts, max_bytes, timeout_s, redirects, transport) -> bytes` | GET url under the policy and return the body, at most max_bytes | done |
| `download(url, dest, *, allowed_hosts, max_bytes, timeout_s, redirects, transport) -> str` | Stream url into dest under the policy and return the SHA-256 hex; dest is removed on any failure | done |
| `_check_url(url, allowed_hosts)` | Refuse a non-https URL or a host outside the allow-list | done |
| `_open(...)` | Follow allowed redirects by hand and yield the final body as capped chunks | done |
| `_capped(chunks, max_bytes)` | Yield chunks and raise once their total passes max_bytes | done |

## guardian/core/binaries.py

Find the pinned scanner binaries in `tools/bin/` and check their versions against `tools/tools.lock`; parse its pinned images.

| Name | Purpose | Status |
|---|---|---|
| `LOCK_PATH`, `BIN_DIR` | `tools/tools.lock` and `tools/bin/` | done |
| `Asset` | One release file for one platform: its URL and published SHA-256 | done |
| `ToolPin` | A tool pinned in tools.lock: version, version command, checksum list URL and assets per platform | done |
| `ImagePin` | A sandbox image pinned in tools.lock: tag reference, platform and manifest digest | done |
| `ImagePin.pinned_ref -> str` | Return ref@digest, the only form an image is pulled or run by | done |
| `BinaryStatus` | Result of checking one pinned tool: where it is, which version it reports, and whether that matches | done |
| `platform_key(system, machine) -> str` | Return the lock file platform key <os>-<arch> for this machine, or for the given names | done |
| `load_lock(path) -> dict[str, ToolPin]` | Parse tools.lock into ToolPins; refuse an asset without a 64-hex SHA-256 | done |
| `load_images(path) -> dict[str, ImagePin]` | Parse the [images] table of tools.lock; refuse an image without a sha256 digest | done |
| `exe_name(name) -> str` | Return the binary file name for name on this OS (.exe on Windows) | done |
| `find(name, bin_dir) -> Path \| None` | Return the pinned binary in bin_dir, or None; PATH is never searched | done |
| `parse_version(output) -> str \| None` | Return the first x.y.z in a tool's version output, or None | done |
| `run_version(path, pin) -> str \| None` | Run the binary's version command through core/proc.py and return the version it reports | done |
| `check(pins, bin_dir, version_of) -> list[BinaryStatus]` | Check each pinned tool: present in bin_dir and reporting exactly the pinned version | done |

## scripts/setup_tools.py

Download the pinned scanner binaries from `tools/tools.lock` into `tools/bin/`, checking each SHA-256.

| Name | Purpose | Status |
|---|---|---|
| `ALLOWED_HOSTS`, `REDIRECTS` | `github.com`, and its one allowed redirect to `release-assets.githubusercontent.com` (D55) | done |
| `extract_binary(asset, member, dest) -> Path` | Write only the top-level member named member from a zip or tar.gz (or the raw asset) to dest | done |
| `install(pin, platform_key, *, bin_dir, download_dir, download) -> Path` | Download pin's asset for platform_key, refuse a SHA-256 mismatch, and install the binary in bin_dir | done |
| `main(argv) -> int` | Install every pinned tool that is missing or at the wrong version; print one line per tool | done |

## scripts/probe_tools.py

Phase 0 tool probe: run each pinned tool on each built fixture with our configs; save scrubbed real output to `tests/fixtures/tool-output/<tool>-<version>/` and facts to `probe.json`.

| Name | Purpose | Status |
|---|---|---|
| `FIXTURE_STAGES`, `STAGES` | Stage functions that need built fixtures; all stage names in run order (`db` first) | done |
| `db_dir(day) -> Path` | Return the dated database snapshot folder .cache/db/<day>/ (D20, D44) | done |
| `tool_env(day) -> dict` | Return the variables that point each tool's cache and database into the workspace | done |
| `run(tool, args, day, timeout_s) -> ProcResult` | Run a pinned tool through core/proc.py with the workspace tool env | done |
| `scrub(text, fixture_root) -> str` | Replace fake secrets with placeholders and local paths with @@FIXTURE@@, @@WORKSPACE@@, @@HOME@@ | done |
| `save(tool, name, text, fixture_root) -> Path` | Write scrubbed output to tests/fixtures/tool-output/<tool>-<version>/<name> | done |
| `fixtures() -> dict` | Build every fixture under .cache/probe/fixtures/ and return name to path | done |
| `stage_db(day, facts)` | Download the Grype database and the OSV offline databases into the dated snapshot folder | done |
| `stage_syft(day, facts, repos)` | Run Syft on every fixture: native JSON and CycloneDX from one run (D53) | done |
| `stage_grype(day, facts, repos)` | Run Grype on each fixture's Syft SBOM with our config and the dated database | done |
| `stage_osv(day, facts, repos)` | Run OSV-Scanner offline on every fixture with our --config, and once on hostile-config without it | done |
| `stage_gitleaks(day, facts, repos)` | Run Gitleaks in git mode on a no-checkout clone (our way) and in the ways the repo could steer it | done |
| `GITLEAKS_FIELDS` | Gitleaks fields kept for the target run (Task 2b allow-list); Secret, Match, Message dropped | done |
| `probe_target(url, ref, day, out) -> dict` | Clone url at ref and run all four tools on it like on a fixture; write raw output to out/ | done |
| `parse_args(argv) -> Namespace` | Parse stage names (all stages when none are given), the snapshot day and --target, --ref, --out | done |
| `main(argv) -> int` | Probe --target end to end, or run the chosen stages on the fixtures and merge facts into probe.json | done |

## guardian/core/sandbox.py

Docker checks for guardian doctor: CLI present, daemon reachable, user permitted, pinned images pulled. The hardened `docker run` arrives in phase 5.

| Name | Purpose | Status |
|---|---|---|
| `Check` | One doctor check: its name, whether it passed and a one-line detail | done |
| `find_docker() -> Path \| None` | Return the docker CLI on PATH, or None | done |
| `_docker_env() -> dict` | Pass DOCKER_HOST through when set, since the clean env otherwise drops how to reach the daemon | done |
| `docker_checks(images, docker, run) -> list[Check]` | Check the docker CLI, the daemon and each pinned image pull, stopping at the first blocking failure | done |

## guardian/cli.py

Command line entry point (`guardian`, argparse). Commands arrive with their phases.

| Name | Purpose | Status |
|---|---|---|
| `doctor_checks() -> list[Check]` | Run every environment check: Python, git, pinned scanner binaries, then Docker and pinned images | done |
| `cmd_doctor(args) -> int` | Print one line per check and return 1 if any failed | done |
| `main(argv) -> int` | Parse argv and run the chosen command | done |

## tests/contract/__init__.py (test infrastructure)

| Name | Purpose | Status |
|---|---|---|
| `load_script(name) -> ModuleType` | Import scripts/<name>.py as a module (scripts/ is not a package) | done |

## tests/fixtures/build.py (test infrastructure)

Build a fixture repo from `tests/fixtures/repos/<name>/` into a git repo, planting generated fake secrets. Used by tests and by the phase 0 tool probe.

| Name | Purpose | Status |
|---|---|---|
| `REPOS`, `NAMES` | The fixture folder and the nine fixture names from DESIGN.md section 11 | done |
| `EXPECTED`, `expected(name) -> dict` | Load the known answers in tests/expected/<name>.toml | done |
| `SECRET_SHAPES` | Fake-secret shapes; a match in a committed file is a leaked literal | done |
| `GIT_ENV` | Fixed author, committer and dates so every build has the same commit ids | done |
| `_stream(label, n, alphabet) -> str` | Return n characters from alphabet derived from label by SHA-256 (deterministic, not random) | done |
| `_private_key(label) -> str` | Return a PEM-shaped fake RSA private key (random bytes, not a key) | done |
| `fake_secrets() -> dict` | Return every placeholder name mapped to its generated fake value | done |
| `_fill(text, secrets) -> str` | Replace each @@NAME@@ placeholder with its fake value | done |
| `Commit` | One fixture commit: files to add from the fixture folder, files to delete, and the message | done |
| `HISTORY` | Commit steps per fixture; fixtures not listed get one commit with every file | done |
| `_git(repo, *args) -> str` | Run git in repo through core/proc.py with the fixed identity; raise on failure | done |
| `RENAMES` | Fixture files stored under another name so they cannot act on this project's git tree (`_gitignore`) | done |
| `_copy(src_root, dest, rel, secrets)` | Copy one fixture file to dest with placeholders filled and RENAMES applied, byte-exact otherwise | done |
| `_hostile_ignore(dest, first_commit) -> str` | Return a .gitleaksignore that lists the planted GitHub token's fingerprints (git and dir mode) | done |
| `build(name, dest) -> Path` | Build fixture name into dest (under .cache/) as a git repo on branch main and return dest | done |
