# Adding a package type

A package type (ecosystem) is one folder, `guardian/packages/<name>/`, with an `__init__.py` that exposes `PLUGIN`, an instance of a `PackageType` subclass (`guardian/core/base.py`). Nothing outside the folder changes; `contract/test_fake_ecosystem` proves it with `tests/fixtures/plugins/toyeco/`.

## Contract

- Declare `name` (the folder name), `purl_types`, `manifests` and/or `lockfiles` (file name patterns) and `priority`.
- Optionally declare `vendor_dirs`: folders of installed third-party packages (npm: `node_modules`). The default `kind_of` never routes a file under them (`vendored(rel_path)`), agent searches skip them, and text read from them never counts as evidence of safety.
- Never import another plugin. `core/`, `steps/`, `rules/` and `agents/` never import a plugin or name one (`contract/test_no_language_in_core`).
- Every hook call goes through `pipeline.safe()`: an exception is recorded as a plugin error and the run goes on.

## Hooks (DESIGN.md section 6)

Override only what the ecosystem improves; everything else keeps the generic default.

| Hook | Step | Default | Returns |
|---|---|---|---|
| `kind_of(rel_path)` | s1 | match `manifests` and `lockfiles` outside `vendor_dirs` | `"manifest"`, `"lockfile"` or `None` |
| `inventory(ctx, components)` | s2 | Syft's components unchanged | `PluginInventory`: components, extra edges, coverage gaps |
| `signals(ctx, components)` | s3 | none | `PluginSignals`: package signals (`target = "package"`, purl, lockfile line), counts, notes |
| `build_file_signals(ctx, path, text, target)` | s3 | none | signals for one Dockerfile (`container`) or workflow (`ci`) |
| `leaks(ctx, paths)` | s3 | none | `Secret` records for credentials in ecosystem config; never the value |
| `archive_ref(ctx, name, version)` | s3, s5 | `None` | `ArchiveRef`: registry archive URL and published hashes, through `core/fetch.py` |
| `base_version(ctx, name, version)` | s5 | `(None, "no base version: this package type cannot name one")` | `(version, note)`: the version the Package Inspector diffs against: the base ref's lockfile version when it differs, else the release before (D75); never query a private name |
| `reachability(ctx, components)` | s4 | `{}` | purl -> `Reachability` (R0 or R1 with import sites and evidence) |
| `agent_tools(ctx)` | s5 | none | `AgentTool` list: read-only tools for agents; raise `ToolRefused` for bad arguments. Archive tools read only the run's copies under `raw/fetched/` (`fetch.fetched`) through `safety.members` and `safety.read_member`; mark README and changelog text `self_description` |
| `norm_name`, `version_key` | all | lowercase; numeric parts | ecosystem name and version rules |

`Ctx` gives the run, the config, the evidence store, the snapshot path (`src/`), the fetch cache and an optional HTTP transport for tests.

## Rules and data

- `rules.toml`: rule titles, base severity (0 to 1), `attack_pattern` or `hygiene`, thresholds. s3 copies the base severity onto each signal; s4 scores it as kind `signal`.
- `knowledge.md`: five to fifteen facts agents get for findings of this ecosystem.
- Registry calls go through `core/fetch.py` (cached, allow-listed hosts). Send only public package names and versions (D63).

## Tests

Add `tests/packages/<name>/`, a fixture repo with known answers in `tests/expected/<name>-app.toml` (every value with its source), and recorded tool and registry output. `contract/test_every_package` and `contract/test_combinations` pick the folder up on their own. No test may reach the network (`tests/conftest.py`).
