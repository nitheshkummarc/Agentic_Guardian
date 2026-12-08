# Code map

Every file in `guardian/` and `scripts/`, and every function, class and hook in them. Check here before writing a new function; reuse what exists. The purpose line matches the docstring.

Status: `planned` or `done`.

## guardian/core/workspace.py

Workspace paths (D54) and the run folder runs/<id>/ with atomic step files and write-once raw output.

| Name | Purpose | Status |
|---|---|---|
| `ROOT` | The workspace root (`supply-guardian/`) | done |
| `cache_dir(*parts) -> Path` | Return ROOT/.cache/<parts>, creating it if missing | done |
| `remove_tree(path)` | Delete path and everything under it, including read-only files such as git objects; missing is fine | done |
| `write_atomic(path, data)` | Write path through a temp file and a rename, creating parent folders. | done |
| `RUNS` | The run folders root, `runs/` | done |
| `Run` | One run folder runs/<id>/: step results in steps/, raw tool output in raw/ (written once). | done |
| `Run.write_step(name, result) -> Path` | Write steps/<name>.json atomically (temp file, then rename). | done |
| `Run.read_step(name, model) -> M` | Read steps/<name>.json through model; a file that does not match raises ValueError. | done |
| `Run.write_json(name, result)` | Write <name> at the run root atomically (run.json, report.json). | done |
| `Run.write_raw(name, data) -> Path` | Write raw/<name> once; an existing file is never replaced (FileExistsError). | done |
| `Run.raw_path(name) -> Path` | Return raw/<name>, refusing names that leave raw/. | done |
| `new_run(runs_dir) -> Run` | Create runs/<YYYYMMDDTHHMMSSZ-xxxx>/ with steps/ and raw/ and return it. | done |
| `open_run(runs_dir, run_id) -> Run` | Return the existing run run_id; FileNotFoundError if absent. | done |
| `EVENTS` | `events.jsonl`: progress events of a run started through steps/sequence.py. | done |
| `append_event(run, event) -> dict` | Append event with its time to events.jsonl and return it as written. | done |
| `read_events(root) -> list[dict]` | Return every event in root/events.jsonl; [] when the run has none (a run older than the file). | done |

## guardian/core/models.py

Data shapes shared across steps (pydantic); step files are validated against these at write and read.

| Name | Purpose | Status |
|---|---|---|
| `Model` | Base for every shape: unknown fields are refused. | done |
| `Consent` | Who agreed to analyse which target, and when (recorded before any fetch). | done |
| `PluginError` | A plugin that failed to load or a hook that raised; the run continues without it. | done |
| `Snapshot` | The analysed copy of the target: commit (None for a plain folder) and how much history it has. | done |
| `Source` | The target as given on the command line: kind, location, and refs (None when not given). | done |
| `ManifestFile` | A manifest or lockfile in the snapshot and the plugin it is routed to. | done |
| `Conflict` | A file two plugins of equal priority both claim; neither gets it. | done |
| `S1Result` | steps/s1.json: source, consent, snapshots, routed manifests and everything skipped or limited. | done |
| `RunMeta` | run.json: run id, target, creation time, tool versions and the status of each step run so far. | done |
| `Component` | One package in the inventory, keyed by purl; direct and dev stay None until a plugin knows. | done |
| `Edge` | A dependency edge: src depends on dst, with the tool or plugin that reported it. | done |
| `Gap` | A manifest (or one entry in it) with no component: a coverage gap, never silently dropped. | done |
| `PluginInventory` | What a plugin's inventory hook returns: its refined components, the edges and gaps it adds. | done |
| `S2Result` | steps/s2.json: components, edges, coverage gaps, counts, and the evidence ids of the raw SBOM files. | done |
| `Score` | One CVSS score as a tool reported it: where it came from, CVSS version, vector and base score. | done |
| `Vuln` | One advisory on one component: Grype and OSV-Scanner records merged by shared ids (D5). | done |
| `Secret` | One committed secret: rule, place, HEAD or history only, vendor prefix; never the value (D8). | done |
| `Signal` | One no-CVE supply-chain finding from a rule: where it is and what matched (never the full line). | done |
| `PluginSignals` | What a plugin's signals hook returns: signals plus the counts and notes s3 records. | done |
| `ArchiveRef` | A package archive as the configured registry publishes it: URL and hashes (algorithm -> hex). | done |
| `DbVersions` | raw/db_versions.json: the snapshot a run scanned with and a hash per database in it (D20, D44). | done |
| `ScanRun` | One scanner run in s3: exit code, outcome and the evidence id of its raw output. | done |
| `S3Result` | steps/s3.json: merged vulnerabilities, secrets, each scanner run, the database snapshot, counts. | done |
| `Reachability` | One package's source-search level with the import sites behind it (file:line) and their evidence. | done |
| `Factor` | One score factor: weight, value 0..1, grade, what it rests on and the evidence it cites. | done |
| `Priority` | One finding's score: factors, overrides applied, band and the confidence shown (D59). | done |
| `IntelSource` | One intel feed in s4: status, cache day, catalog version or score dates, and its evidence id. | done |
| `S4Result` | steps/s4.json: one priority per finding (highest first), the intel used, counts and notes. | done |
| `AgentStatus` | ok, not_run, masked, blocked, invalid, budget, failed (DESIGN.md section 7). | done |
| `AgentUsage` | Model requests, tool calls and reported tokens of one agent call. | done |
| `AgentResult` | One agent call (DESIGN.md section 7): status, checked output or None, dropped claims, masked count, `answered_by`. | done |
| `Opinion` | The AI opinion on one finding: triage, optional challenge and rebuttal, code-decided outcome. | done |
| `Opinion.calls() -> list[AgentResult]` | Return the agent calls in order: triage, challenge, rebuttal. | done |
| `S5Result` | steps/s5.json: agent opinions (advice only, R8), the pinned provider and model, call counts. | done |
| `Inspection` | The AI opinion on one rule-flagged package: inspection, optional challenge and rebuttal (D75). | done |
| `Inspection.calls() -> list[AgentResult]` | Return the agent calls in order: inspection, challenge, rebuttal. | done |
| `Review` | The Upgrade Reviewer's opinion on one actionable plan; plan code never reads it (R8, D74). | done |
| `Review.calls() -> list[AgentResult]` | Return the one agent call. | done |
| `Edit` | One file change a plan makes (core/edits.py): a JSON key path set, or one line replaced. | done |
| `Fix` | What a plugin's plan_fix returns: edits, or the reason the plan stays manual. | done |
| `Plan` | One plan (Task 4): a package to one version through edits, or a manual plan with its reason. | done |
| `PlansResult` | steps/plans.json: the plans s5 made from s3 (code only, R8), counts and notes. | done |
| `Decision` | approve, reject, defer, acknowledge. | done |
| `Approval` | One gate decision (A1 per plan, A2 per set): who decided what, on which hash, when. | done |
| `Approvals` | approvals.json: every gate decision in order; the latest per gate and target stands. | done |
| `Relock` | A plugin's refresh_lock result: status, the exact command flags, lockfiles rewritten, findings. | done |
| `SetPlan` | One plan in a set, by id and the plan_hash A1 approved. | done |
| `PlanSet` | raw/sets/<id>/set.json (A2): approved plans, stored files, combined patch, relock record, set_hash. | done |
| `Verdict` | VERIFIED, PARTIAL, FAILED (Task 5). | done |
| `S6Check` | One s6 check (set_hash, apply, install, build, test, rescan): its state, detail and log. | done |
| `S6Result` | steps/s6.json: the set validated, each check, the code verdict, the before and after comparison, per-plan retries. | done |
| `EvidenceRef` | One evidence record a finding cites, as evidence.jsonl holds it; kind None when it is missing. | done |
| `Finding` | One finding in the report: the s3 finding, its s4 priority (None: not scored) and dependency path. | done |
| `SecretFinding` | One secret in the report: the s3 secret and its s4 priority (None: not scored). | done |
| `SignalFinding` | One signal in the report: the s3 signal and its s4 priority (None: not scored). | done |
| `StepLine` | One pipeline step's status in the report, with its notes. | done |
| `Report` | report.json: the facts report.html is rendered from, copied from the run's step files. | done |
| `S8Result` | steps/s8.json: the report files written and notes. | done |

## guardian/core/config.py

Load config/guardian.toml and merge a user file over it, refusing unknown keys and wrong types.

| Name | Purpose | Status |
|---|---|---|
| `ConfigError` | A user config key that does not exist in the defaults, or has another type. | done |
| `load(user) -> dict[str, Any]` | Return the defaults, with the user file's values merged in when given. | done |
| `_merge(base, over, prefix) -> None` | Copy over into base key by key, checking each key exists with the same type. | done |
| `_same_type(default, value) -> bool` | Return whether value may replace default: same type, ints allowed for floats, bools never for ints. | done |

## guardian/core/identity.py

Package URLs (purl) and the generic name and version rules plugins can override.

| Name | Purpose | Status |
|---|---|---|
| `Purl` | A parsed purl: type, namespace (None if absent), name and version (None if absent). | done |
| `parse_purl(purl) -> Purl` | Parse pkg:type/namespace/name@version; qualifiers and subpath are dropped. | done |
| `canonical(purl) -> str` | Return the component key: qualifiers sorted, subpath kept (both identify a package, B-016). | done |
| `MatchKey`, `match_key(purl) -> MatchKey` | Return the scanner-to-component join key: no qualifiers, generic name and version, subpath kept. | done |
| `generic_norm_name(name) -> str` | Lowercase a package name (generic default, DESIGN.md section 6). | done |
| `generic_version_key(version) -> tuple[tuple[int, int \| str], ...]` | Order versions by numeric parts, text parts after numbers (heuristic default). | done |

## guardian/core/evidence.py

Evidence store: append-only evidence.jsonl, one record per fact, ids E0001, E0002, ...

| Name | Purpose | Status |
|---|---|---|
| `sha256(path) -> str` | Return the SHA-256 hex of a file, read in 1 MiB chunks. | done |
| `Store` | Append-only evidence records of one run. | done |
| `Store.__init__(path) -> None` | Open path, counting the records already in it. | done |
| `Store.add(kind, ref, data) -> str` | Append one record and return its new E-id. | done |
| `Store.get(eid) -> dict[str, Any]` | Return the record with eid; KeyError if it does not exist. | done |

## guardian/core/audit.py

Hash-chained audit.jsonl (D35): each record holds the hash of the one before it.

| Name | Purpose | Status |
|---|---|---|
| `_digest(prev, at, event) -> str` | Return the SHA-256 that binds a record to its predecessor. | done |
| `append(path, event) -> str` | Append event to the chain and return its hash. | done |
| `verify(path) -> int \| None` | Return the 1-based line of the first broken record, or None when the chain is intact. | done |

## guardian/core/safety.py

Input safety: git URL allow-list, capped unzip and fetched-archive reads, consent record.

| Name | Purpose | Status |
|---|---|---|
| `SafetyError` | Input refused by a safety rule. | done |
| `check_git_url(url, allowed_hosts) -> str` | Return url if it is https://<allowed host>/<owner>/<repo>; raise SafetyError otherwise. | done |
| `safe_unzip(archive, dest, max_bytes, max_files) -> None` | Extract archive under dest; refuse escaping names, links, too many files or too many bytes. | done |
| `MAX_MEMBERS`, `MAX_FILE_BYTES` | Fetched-archive caps: 5000 entries, 1 MiB read per file. | done |
| `_files(archive) -> dict[str, TarInfo]` | Return the regular files of a tar archive by path, the shared top folder (npm: package/) removed. | done |
| `members(archive) -> dict[str, int]` | Return {path: size} of the files in a fetched archive; headers only, nothing extracted or run. | done |
| `read_member(archive, path) -> bytes` | Return one file of a fetched archive by the path members() gives, cut at MAX_FILE_BYTES. | done |
| `consent(by, target) -> Consent` | Record that a named person agreed to analyse target; a blank name is refused. | done |

## guardian/core/base.py

PackageType: the plugin interface and its generic behaviour (DESIGN.md section 6).

| Name | Purpose | Status |
|---|---|---|
| `PackageType` | Base for every ecosystem plugin; each hook here is the fallback a plugin may override. | done |
| `PackageType.vendor_dirs` | Installed third-party package folders: skipped by agent searches; their text is the package's own (R7). | done |
| `PackageType.vendored(rel_path) -> bool` | Return whether rel_path lies inside one of vendor_dirs. | done |
| `PackageType.kind_of(rel_path) -> FileKind \| None` | Return manifest or lockfile when the file name matches a declared pattern outside vendor_dirs. | done |
| `PackageType.inventory(ctx, components) -> PluginInventory` | Refine Syft's components of this plugin's purl types; generic: unchanged, no edges or gaps. | done |
| `PackageType.signals(ctx, components) -> PluginSignals` | Package signals (typosquat, install scripts, integrity); generic: none. | done |
| `PackageType.build_file_signals(ctx, path, text, target) -> list[Signal]` | Install-command signals in one Dockerfile or CI workflow; generic: none. | done |
| `PackageType.leaks(ctx, paths) -> list[Secret]` | Credentials in this ecosystem's config files at HEAD (kind secret); generic: none. | done |
| `PackageType.archive_ref(ctx, name, version) -> ArchiveRef \| None` | Registry archive URL and published hashes for name@version; generic: None (fetch not available). | done |
| `PackageType.base_version(ctx, name, version) -> tuple[str \| None, str]` | Version to diff a flagged package against and where it came from (D75); generic: none. | done |
| `PackageType.reachability(ctx, components) -> dict[str, Reachability]` | Source-search level per purl; generic: empty, so every finding keeps the prior. | done |
| `PackageType.agent_tools(ctx) -> list[AgentTool]` | Ecosystem-aware read-only tools for agents (s5); generic: none. | done |
| `ToolRefused` | A read-only agent tool refuses its arguments; the harness tells the model and the call goes on. | done |
| `ToolOut` | A tool result: text for the model, the evidence ref it is stored under (None: not stored). | done |
| `AgentTool` | A read-only tool offered to agents: name, description, JSON schema of its arguments, the function. | done |
| `PackageType.plan_fix(ctx, name, versions, to) -> Fix` | Edits moving name from versions to to; generic: manual, no edits for this package type in v1. | done |
| `PackageType.apply(root, plan_edits) -> list[str]` | Apply plan edits under root and return the changed files; generic: core/edits.py kinds. | done |
| `PackageType.refresh_lock(ctx, changed) -> Relock` | Relock in ctx.snapshot (the set's throwaway copy) after edits to changed; generic: not_run. | done |
| `PackageType.test_plan(ctx) -> list[SandboxPlan]` | s6 commands per project in ctx.snapshot (the applied copy); generic: none, checks not_run. | done |
| `SandboxPlan` | What s6 runs for one project: image key in tools.lock, install, optional build and tests, a warning. | done |
| `PackageType.norm_name(name) -> str` | Normalise a package name; generic: lowercase. | done |
| `PackageType.version_key(version) -> tuple[tuple[int, int \| str], ...]` | Sort key for versions; generic: numeric parts (heuristic). | done |

## guardian/core/plugins.py

Discover plugins in guardian/packages/*, check their contract, route files to them, record load errors.

| Name | Purpose | Status |
|---|---|---|
| `RouteConflict` | Two plugins with the same priority claim one file | done |
| `RouteConflict.__init__(path, plugins, priority)` | Keep the claiming plugin names for the s1 record | done |
| `Registry` | Loaded plugins by name and the plugins that failed to load. | done |
| `Registry.route(rel_path) -> tuple[str, FileKind] \| None` | Return (plugin, kind) for the highest-priority claim on rel_path, None if unclaimed. | done |
| `_contract_error(name, plugin) -> str \| None` | Return why plugin breaks the contract (DESIGN.md section 6), or None. | done |
| `discover(root, enabled, disabled) -> Registry` | Load each enabled plugin folder under root; a failure is recorded, never raised (rule 5). | done |

## guardian/core/pipeline.py

Step bookkeeping and per-plugin isolation: run.json status per step; safe() for every plugin hook.

| Name | Purpose | Status |
|---|---|---|
| `record_status(run, step, status, target) -> None` | Create or update run.json with a step's status; the first call records target and tool versions. | done |
| `safe(plugin, hook, fn, *args, default) -> tuple[T, PluginError \| None]` | Return (fn(*args), None), or (default, PluginError) if fn raises (design rule 5). | done |

## guardian/core/context.py

Ctx: what every plugin hook receives (run folder, config, evidence store, the snapshot path).

| Name | Purpose | Status |
|---|---|---|
| `Ctx` | Read-mostly context for one run; plugins write only through run and evidence. | done |

## guardian/core/gitops.py

Snapshot clones of the target (history optional) and no-checkout scan clones (D41).

| Name | Purpose | Status |
|---|---|---|
| `GitError` | A git command failed or was given an unsafe argument. | done |
| `_git(*args, cwd_repo) -> str` | Run git through core/proc.py (optionally -C cwd_repo) and return stdout; raise GitError on failure. | done |
| `snapshot(source, dest, ref, full_history) -> Snapshot` | Copy source (https URL, git folder or plain folder) to dest at ref; return commit and history depth. | done |
| `_copy_folder(src, dest) -> Snapshot` | Copy a plain folder without following or copying symlinks; record what was skipped. | done |
| `scan_clone(snapshot_dir, dest) -> Path` | Make a no-checkout clone sharing snapshot_dir's objects: no working files, same HEAD. | done |
| `head_tree(src, dest) -> Path` | Make a HEAD tree of src without its root .gitleaksignore (D41): sparse checkout, or a filtered copy. | done |
| `commit_count(repo) -> int` | Return the number of commits reachable from HEAD. | done |
| `tracked_paths(repo) -> list[str]` | Return the files tracked at HEAD, as git spells them. | done |
| `added_paths(repo) -> set[str]` | Return every path ever added in the history of HEAD. | done |
| `show_head(repo, path) -> str \| None` | Return the text of path at HEAD, or None when HEAD does not have it. | done |

## guardian/steps/s1_intake.py

s1 intake: check the target, record consent, snapshot it, route every manifest to a plugin.

| Name | Purpose | Status |
|---|---|---|
| `MAX_FILES` | File cap for the walk (50,000) | done |
| `classify(target, allowed_hosts) -> SourceKind` | Return git, zip or folder for target; refuse a disallowed URL or a missing path before any fetch. | done |
| `intake(target, consent_by, cfg, runs_dir, registry, ref, base_ref, run) -> tuple[workspace.Run, S1Result]` | Run s1 into run (a new run when None) and write steps/s1.json and run.json; return both. | done |
| `_snapshot(kind, target, run, cfg, ref) -> Snapshot` | Unpack a zip or clone or copy the target into runs/<id>/src/. | done |
| `_base(run, base_ref, res) -> Snapshot \| None` | Check out base_ref from the local snapshot into base/; record why when it cannot. | done |
| `_route(src, reg, res) -> None` | Walk src (not .git) and route each file; conflicts and the file cap are recorded. | done |
| `_tree_bytes(root) -> int` | Return the size of the working files under root, .git excluded. | done |
| `_finish(run, target, res) -> S1Result` | Write steps/s1.json and run.json with the s1 status. | done |

## guardian/core/scanners.py

Run the pinned scanners with our configs from config/tools/ (design rule 9); Gitleaks output is reduced.

| Name | Purpose | Status |
|---|---|---|
| `CONFIG` | `config/tools/` | done |
| `_exe(tool) -> str` | Return the pinned binary path; raise when setup_tools has not installed it. | done |
| `syft(src, json_out, cdx_out) -> proc.ProcResult` | Run Syft on src once, writing native JSON and CycloneDX (D53); both outputs must not exist yet. | done |
| `OSV_LOCAL_ONLY` | `--no-resolve` (B-020) and `--no-call-analysis all` (B-021), on every OSV-Scanner run | done |
| `_grype(source, snapshot) -> proc.ProcResult` | Run Grype on source (scheme:path) against the snapshot's database only; JSON on stdout. | done |
| `grype(sbom, snapshot) -> proc.ProcResult` | Run Grype on a Syft JSON SBOM against the snapshot's database only; JSON on stdout. | done |
| `grype_purls(purls, snapshot) -> proc.ProcResult` | Run Grype on a file of purls, one per line, against the snapshot's database only (D72). | done |
| `grype_db_update(dest) -> proc.ProcResult` | Download the current Grype database into dest (a new snapshot's grype/ folder). | done |
| `osv(src, db_dir, download) -> proc.ProcResult` | Run OSV-Scanner offline on src with db_dir as its database folder; JSON on stdout. | done |
| `GITLEAKS_FIELDS` | DESIGN.md Task 2b allow-list (D40); every other field is dropped | done |
| `gitleaks(mode, source, ignore_dir, max_mb, max_commits) -> proc.ProcResult` | Run Gitleaks on a no-checkout clone (git) or a HEAD tree (dir); the report comes on stdout only. | done |
| `Leak` | One Gitleaks finding: allow-listed fields, vendor prefix, and whether HEAD still holds it. | done |
| `gitleaks_stdin(text) -> ProcResult` | Scan text on stdin with our config, gitleaks:allow ignored (R2 egress scan); report on stdout only. | done |
| `gitleaks_findings(stdout, root, at_head) -> list[Leak]` | Reduce a Gitleaks JSON report; Secret is read once here (prefix, HEAD check), then dropped. | done |

## guardian/steps/s2_inventory.py

s2 inventory: Syft SBOM into components and edges, plugins refine through safe(), gaps recorded.

| Name | Purpose | Status |
|---|---|---|
| `SYFT` | found_by label of components from the Syft SBOM; s3 reads it to find plugin-only components. | done |
| `Parsed` | Components (one per purl), edges between them, and the counts behind them. | done |
| `parse_syft(doc, evidence_id) -> Parsed` | Turn Syft native JSON into components merged by purl and dependent -> dependency edges. | done |
| `cdx_counts(cdx) -> dict[str, int]` | Count CycloneDX components and the file components among them (filtered by type, never inventoried). | done |
| `inventory(run, cfg, registry) -> S2Result` | Run s2 on the s1 snapshot and write steps/s2.json; not_run when s1 has no snapshot. | done |
| `_refine(ctx, registry, components) -> tuple[PluginInventory, list[PluginError]]` | Let each plugin refine its purl types and add edges and gaps; a failing hook keeps Syft's list. | done |
| `merge_edges(edges) -> list[Edge]` | One edge per (src, dst); source lists every tool or plugin that reported it ("npm,syft"). | done |
| `_gaps(s1, components) -> list[Gap]` | Record each routed manifest no component was found in. | done |
| `_finish(run, res) -> S2Result` | Write steps/s2.json and the s2 status in run.json. | done |

## guardian/core/dbcache.py

Shared dated vulnerability-database snapshots .cache/db/<day>/: select, create, hash, prune (D20, D44).

| Name | Purpose | Status |
|---|---|---|
| `DbError` | No usable database snapshot: none fresh enough and creating one failed. | done |
| `_import_json(snap) -> Path \| None` | Return Grype's import.json in snap (under its schema folder), or None. | done |
| `osv_dir(snap) -> Path` | Return the OSV-Scanner offline database folder of a snapshot. | done |
| `select(root, today, max_age_days) -> Path \| None` | Return the newest snapshot under root with a Grype database and a day within max_age_days, or None. | done |
| `current(root, today, max_age_days, runs_dir, update) -> Path` | Return a fresh snapshot; otherwise create today's with update, then prune unreferenced ones. | done |
| `fill_osv(snap, src) -> list[str]` | Download the OSV databases src needs into a staging folder; move in only ecosystems snap lacks. | done |
| `add_missing_osv(snap, staging) -> list[str]` | Move ecosystem folders snap lacks from staging into snap; existing ones are never replaced. | done |
| `_move(src, dest)` | Rename src to dest, retrying while Windows refuses it (WinError 5); DbError when it never succeeds. | done |
| `MOVE_TRIES` | Rename tries for a fresh OSV zip's brief lock: 5, waits 1+2+3+4 s at most (B-069). | done |
| `versions(snap) -> DbVersions` | Return the snapshot id and hashes: Grype import.json digest and checksums, sha256 of each OSV zip. | done |
| `verify(recorded, root) -> Path \| None` | Return the recorded snapshot while its recorded hashes match, else None; never another snapshot. | done |
| `prune(root, runs_dirs, keep) -> list[str]` | Delete dated snapshots no run under runs_dirs references, except keep; return the deleted days. | done |

## guardian/steps/s3_risks.py

s3 risks: Grype and OSV-Scanner on the dated snapshot, merged (D5); Gitleaks and file rules.

| Name | Purpose | Status |
|---|---|---|
| `Record` | One advisory as one scanner reported it for one package. | done |
| `_severity(label) -> Severity \| None` | Map a scanner severity label to ours; Unknown and missing give None. | done |
| `_worst(labels) -> Severity \| None` | Return the highest severity among labels, None when all are unknown. | done |
| `_cvss_version(vector, kind) -> str \| None` | Return the CVSS version a vector states ("3.1", "4.0"); "2.0" for an unprefixed V2 vector. | done |
| `_number(text) -> float \| None` | Return text as a float, None when it is not a number (OSV-Scanner writes "" for no score). | done |
| `choose_cvss(scores) -> Score \| None` | Pick one score (D57): publisher, then NVD primary, then others; CVSS 3.x, then 4.0, then 2.0. | done |
| `_short(text) -> str \| None` | Return the first line of advisory text, at most 300 characters. | done |
| `_versions(items) -> list[str]` | Return unique versions in generic version order. | done |
| `grype_records(doc, tool) -> tuple[list[Record], int]` | Turn Grype JSON matches into records labelled tool; also return how many matches had no purl. | done |
| `_rel(path, src) -> str` | Return path relative to src; OSV-Scanner may print it without the drive (B-012). | done |
| `osv_records(doc, src) -> tuple[list[Record], int]` | Turn OSV-Scanner JSON groups into records, one per group; also return packages without a purl. | done |
| `_plain(purl) -> str` | Return purl without qualifiers, subpath kept. | done |
| `_clusters(records) -> list[list[Record]]` | Group records whose id sets overlap, transitively. | done |
| `_primary(advisory_id) -> tuple[int, str]` | Sort key for the id that names a finding: GHSA first, CVE last. | done |
| `_vuln(purl, comp, cluster) -> Vuln` | Build one finding from records of the same advisory on the same package. | done |
| `merge(records, components) -> list[Vuln]` | Join records to components by match key and merge each package's records by shared ids (union). | done |
| `counts(vulns) -> dict[str, int]` | Count findings, advisories, one-sided findings, scanner-chosen versions and severities. | done |
| `_keep(run, store, tool, res, ok) -> tuple[ScanRun, dict[str, Any] \| None]` | Write the tool's stdout once to raw/ with an evidence record; return its ScanRun and parsed JSON. | done |
| `risks(run, cfg, today, registry, transport, fetch_root) -> S3Result` | Run s3: vulnerabilities, leaks in files and history, rule and plugin signals; write steps/s3.json. | done |
| `_vulnerabilities(run, cfg, store, today) -> S3Result` | Scan with Grype and OSV-Scanner and merge; not_run without an inventory or a snapshot. | done |
| `GRYPE_PURLS`, `PURLS` | Label and raw/plugin-purls.txt of the Grype run on components no Syft artifact covers (D72); s6 never counts its findings fixed from a Syft rescan. | done |
| `leaks(run, cfg, store) -> tuple[StepStatus, list[Secret], list[ScanRun], list[str]]` | Scan the snapshot for secrets with Gitleaks and rules/files.py; keep no value (Task 2b). | done |
| `_plan(src, work, history, cap, notes) -> list[tuple[Literal['git', 'dir'], Path, int \| None, str]]` | Return the Gitleaks runs: git mode on a scan clone; HEAD dir mode when history is off or capped. | done |
| `_always(file, secret) -> bool` | Return True: a HEAD tree holds only HEAD content. | done |
| `_secrets(found, src, git, history, store) -> list[Secret]` | Turn Gitleaks findings and rules/files.py hits into numbered secrets, one per place. | done |
| `signals(run, store, registry, ctx, res) -> tuple[list[Signal], list[str]]` | Run the Dockerfile and CI rules and each plugin's build-file and package signals at HEAD. | done |
| `_plugin_leaks(ctx, registry, secrets, errors) -> list[Secret]` | Add each plugin's ecosystem-config secrets at HEAD; a place another tool reported stays one secret. | done |
| `_head_files(src) -> tuple[list[str], dict[str, str]]` | Return the files at HEAD and the text of each Dockerfile and workflow the rules read. | done |
| `_walk(src) -> list[str]` | Return every file under src (a target with no git), as posix paths. | done |
| `secret_counts(secrets) -> dict[str, int]` | Count secrets: all, at HEAD, only in history, in test or docs paths, and by tool. | done |
| `_finish(run, res) -> S3Result` | Write steps/s3.json and the s3 status in run.json. | done |

## guardian/core/redact.py

Masking: the only code that turns a secret into something shown, a known vendor prefix or nothing (D8).

| Name | Purpose | Status |
|---|---|---|
| `PREFIXES` | Non-secret prefixes vendors put on their tokens; no hash is ever kept | done |
| `prefix(secret) -> str \| None` | Return the known vendor prefix secret starts with, or None. | done |
| `MASK` | The text a masked value becomes: `[MASKED]`. | done |
| `mask(text) -> tuple[str, int]` | Replace private key blocks and prefixed vendor tokens with MASK; return the text and the count. | done |

## guardian/rules/files.py

Leak rules by file: committed .env and key files; secret-named literals in Dockerfiles and workflows.

| Name | Purpose | Status |
|---|---|---|
| `ENV_FILE`, `ENV_TEMPLATES`, `KEY_NAMES`, `KEY_SUFFIXES`, `SECRET_NAME`, `DOCKER_LINE`, `YAML_PAIR`, `WORKFLOW`, `TEST_DIRS`, `TEST_FILE` | Name and line patterns | done |
| `Hit` | One file-rule finding: rule id, file, line (None for a whole file), what matched by name, at HEAD. | done |
| `_file_rule(path) -> str \| None` | Return env-file or key-file when the path's name is one, else None. | done |
| `file_hits(head, history) -> list[Hit]` | Flag committed env and private-key files by name, at HEAD or only in history. | done |
| `_literal(value) -> bool` | Return whether value is a literal (not empty, not a variable or a CI expression). | done |
| `_docker_hit(path, n, line) -> Hit \| None` | Return a hit for an ARG or ENV line that sets a secret-named variable to a literal. | done |
| `_workflow_hit(path, n, line) -> Hit \| None` | Return a hit for a workflow key with a secret-like name set to a literal value. | done |
| `is_dockerfile(path) -> bool` | Return whether path names a Dockerfile. | done |
| `wants_content(path) -> bool` | Return whether content_hits reads this file (a Dockerfile or a workflow). | done |
| `content_hits(path, text) -> list[Hit]` | Flag secret-named literals in a Dockerfile (ARG, ENV) or a workflow file; no value is kept. | done |
| `is_test_or_docs(path) -> bool` | Return whether path is in a test, example or docs folder, or is a test or Markdown file. | done |

## guardian/rules/docker.py

Dockerfile signals: base image on latest or no tag, remote script piped to a shell.

| Name | Purpose | Status |
|---|---|---|
| `FROM_LINE`, `PIPE_SHELL` | FROM line with optional flags and stage name; curl or wget piped into a shell | done |
| `_untagged(image, stages) -> bool` | Return whether a FROM image has no tag or latest; skip stages, scratch, digests, variables. | done |
| `hits(path, text) -> list[Hit]` | Return the Dockerfile signals in text; details name the image or the tools, never the whole line. | done |

## guardian/rules/ci.py

Workflow signals: third-party action not pinned to a commit SHA, remote script piped to a shell.

| Name | Purpose | Status |
|---|---|---|
| `USES`, `SHA`, `FIRST_PARTY` | uses: line, a full 40-hex commit SHA, GitHub's own action owners | done |
| `_unpinned(ref) -> bool` | Return whether a uses: ref is a third-party action not pinned to a full commit SHA. | done |
| `hits(path, text) -> list[Hit]` | Return the workflow signals in text; details name the action or the tools, never the whole line. | done |

## guardian/rules/rules.toml

Repo rules (no plugin): base severity 0..1, attack_pattern or hygiene, ci or container target (Task 3).

## guardian/rules/secret_severity.toml

Severity label per Gitleaks rule id and rules/files.py rule id, default medium (D42, D60).


## guardian/core/intel.py

CISA KEV and FIRST EPSS through core/http.py, cached per day in <root>/<YYYY-MM-DD>/ (D33).

| Name | Purpose | Status |
|---|---|---|
| `KEV_URL`, `EPSS_URL`, `EPSS_BATCH` | Feed URLs; at most 50 CVE ids per EPSS request (the API pages at 100) | done |
| `IntelError` | A feed that failed, was refused by the HTTP policy, or answered with an error or partial body. | done |
| `KevEntry` | One CVE in CISA KEV: date added and known ransomware use as the feed states it. | done |
| `Kev` | The KEV catalog: its version, release time and entries by CVE. | done |
| `Epss` | One EPSS score: probability of exploitation in 30 days, its percentile and score date. | done |
| `_json(data, what) -> Any` | Return parsed JSON or raise IntelError naming the feed. | done |
| `parse_kev(data) -> Kev` | Parse the KEV JSON feed; a count that differs from its entries raises IntelError. | done |
| `_epss_rows(doc) -> list[dict]` | Return the data rows of one EPSS response; an error status or a paged answer raises IntelError. | done |
| `_epss(row) -> Epss` | Return one EPSS row as Epss. | done |
| `parse_epss(data) -> dict[str, Epss]` | Parse one EPSS API response into scores by CVE; CVEs EPSS has no score for are absent. | done |
| `_fresh_days(root, today, cache_days) -> list[Path]` | Return day folders under root from today - cache_days to today, newest first. | done |
| `_get(url, http_cfg, transport) -> bytes` | GET url under the [http] policy; any refusal or failure becomes IntelError. | done |
| `kev(root, today, cache_days, http_cfg, transport) -> tuple[Kev, Path]` | Return the KEV catalog and its cached feed file, downloading it at most once per cache_days. | done |
| `epss(root, today, cache_days, cves, http_cfg, transport) -> dict[str, Epss \| None]` | Return EPSS per CVE (None: EPSS has no score); asks only for CVEs not cached within cache_days. | done |
| `_query(cves) -> str` | Return the EPSS API URL for a batch of CVE ids. | done |

## guardian/steps/s4_prioritise.py

s4 prioritise, kind vuln: weighted factors with grades, priors, overrides and bands (Task 3, D59).

| Name | Purpose | Status |
|---|---|---|
| `band(score, bands) -> Band` | Return the band score falls in; below low is info. | done |
| `cves(v) -> list[str]` | Return the finding's well-formed CVE ids (advisory and aliases). | done |
| `_severity(v, kind) -> tuple[float, Grade, str, list[str]]` | Severity: chosen CVSS score (D57), else the label, else the prior. | done |
| `_exploitability(ids, kev, epss, prior, evidence_ids) -> tuple[float, Grade, str, list[str], bool \| None]` | Exploitability: KEV 1.0, else the highest EPSS of the CVEs, else the prior; also KEV listed or None. | done |
| `_reachability(reach, comp, kev_listed, kind) -> tuple[float, Grade, str, list[str]]` | Reachability from the source-search level; R0 only for a direct dependency and never for KEV (D13). | done |
| `_exposure(c, cfg) -> tuple[float, Grade, str, list[str]]` | Exposure from the inventory dev flag and [context] internet_facing; unknown dev keeps the prior. | done |
| `_fix(v) -> tuple[float, Grade, str, list[str]]` | Fix availability: 1.0 when a tool lists a fixed version, else 0.0. | done |
| `score_vuln(v, comp, kev, epss, cfg, reach, evidence_ids) -> Priority` | Score one vuln finding; kev or epss None means that feed is unavailable. | done |
| `score_secret(k, cfg) -> Priority` | Score one committed secret: severity map, exploitability prior, exposure by place, rotation (D60). | done |
| `score_signal(s, cfg) -> Priority` | Score one signal: severity, pattern, then reachability and exposure by target and dev flag (Task 3). | done |
| `_signal_place(s, kind) -> tuple[Part, Part]` | Return (reachability, exposure) of a signal: fixed for CI and container; a package uses dev. | done |
| `_keep(run, store, name, data, info) -> str` | Write raw/intel/<name> once and return its evidence id. | done |
| `_intel(run, cfg, ids, today, root, transport) -> tuple[intel.Kev \| None, dict[str, intel.Epss \| None] \| None, list[IntelSource]]` | Look up KEV and EPSS for ids, keep what was used in raw/intel/, and report each feed's status. | done |
| `_basis(p, name) -> str` | Return the basis text of factor name. | done |
| `counts(priorities) -> dict[str, int]` | Count findings per band, KEV, EPSS, no CVE, label or no severity, unconfirmed, secrets and signals. | done |
| `prioritise(run, cfg, today, transport, intel_root, registry) -> S4Result` | Score every s3 finding and write steps/s4.json; not_run when s3 found nothing it could scan. | done |
| `_reach(run, cfg, registry, comps) -> tuple[dict[str, Reachability], list[PluginError]]` | Ask each plugin for source-search levels of its components; a failing hook leaves them unknown. | done |
| `_levels(reach) -> dict[str, int]` | Count packages per source-search level. | done |
| `_finish(run, res) -> S4Result` | Write steps/s4.json and the s4 status in run.json. | done |

## guardian/core/report.py

Build report.json from a run's step files and render the self-contained report.html from it.

| Name | Purpose | Status |
|---|---|---|
| `_load(run, name, model) -> M \| None` | Return steps/<name>.json through model, or None when the step did not write it. | done |
| `paths(components, edges) -> dict[str, list[str]]` | Return the shortest path from a root (a component nothing depends on) to every reachable component. | done |
| `build(run) -> Report` | Collect the run's step files into a Report; missing steps are not_run, nothing is filled in. | done |
| `_evidence(store, eid) -> EvidenceRef` | Return one evidence record, or a reference marked missing. | done |
| `_num(x) -> str` | Return a number as plain text that parses back to the same value. | done |
| `_k(key, value) -> str` | Return a number in a span keyed for the s8 check (every number equals steps/*.json). | done |
| `_short(purl) -> str` | Return name@version from a purl, for paths and headings. | done |
| `_advisory_link(adv) -> str` | Return a link to the advisory's public page when its id has a known home, else the plain id. | done |
| `_band(band) -> str` | Return the band as a word with its colour (text plus colour, frontend.md). | done |
| `_cvss_rows(fid, scores, chosen) -> str` | Return one table row per CVSS score, the D57 choice marked. | done |
| `_factor_rows(p) -> str` | Return one table row per score factor: weight, value, grade, basis. | done |
| `_evidence_items(ids, refs) -> str` | Return list items for evidence ids: kind, a link to the raw file and the recorded excerpt. | done |
| `_score_head(fid, p) -> str` | Return the band, score, confidence and overrides line of one finding. | done |
| `_factors(p) -> str` | Return the score factor table, or nothing when not scored. | done |
| `_secret(s, refs) -> str` | Return one secret's section: where it is, rule, vendor prefix only, score and evidence. | done |
| `_agent_block(title, r, refs) -> str` | Return one agent's part of an AI opinion: status, conclusion, claims with evidence links, counts. | done |
| `_opinion(o, refs) -> str` | Return a finding's AI opinion block (R14), or nothing when no agent looked at it. | done |
| `_finding(f, refs, o) -> str` | Return one finding's section, with its AI opinion when there is one. | done |
| `_ai_part(r) -> str` | Return the AI summary line: how many findings got an opinion, by which model, values masked. | done |
| `_overview_score(fid, p) -> str` | Return the band and score cell of a findings or secrets table. | done |
| `_secrets_part(r) -> str` | Return the secrets table and sections; values are never shown, only a vendor prefix. | done |
| `_signal(s, refs, i) -> str` | Return one signal's section: rule, file and line, what matched, score, evidence, inspection. | done |
| `_inspection(i, refs) -> str` | Return a flagged package's AI opinion block (R14), or nothing when it was not inspected. | done |
| `_reviews_part(r) -> str` | Return the plan reviews: the Upgrade Reviewer's AI opinion per reviewed plan (R14). | done |
| `_package_line(g) -> str` | Return the package and dev-or-production row of a package signal, or nothing. | done |
| `_signals_part(r) -> str` | Return the signals table and sections (Dockerfile, CI and package rules). | done |
| `render(r) -> str` | Return report.html for a Report: plain HTML and inline CSS, no scripts or outside requests. | done |
| `write(run, r) -> list[str]` | Write report.json and report.html at the run root; return their names. | done |

## guardian/steps/s8_report.py

s8 report: report.json and report.html from the run's step files; always runs (D31).

| Name | Purpose | Status |
|---|---|---|
| `report(run) -> S8Result` | Build and write the report, then steps/s8.json and the s8 status in run.json. | done |

## guardian/core/proc.py

Run a subprocess with no shell, a timeout, a clean environment and an empty working dir and HOME.

| Name | Purpose | Status |
|---|---|---|
| `ProcResult` | Outcome of one subprocess run: exit code (None if it never finished), raw stdout bytes, stderr text | done |
| `clean_env(home, extra) -> dict` | Return a minimal environment: OS essentials, every home variable set to home, then extra | done |
| `run(argv, *, timeout_s, env, stdin) -> ProcResult` | Run argv without a shell in a fresh empty dir under .cache/proc/ (also HOME); stdin bytes or none. | done |
| `_text(data) -> str` | Decode stderr bytes for messages; undecodable bytes are replaced | done |
| `_since(start) -> float` | Seconds since start, rounded to milliseconds | done |

## guardian/core/http.py

HTTP on httpx: host allow-list, https only, no cross-host redirects, size caps, timeouts.

| Name | Purpose | Status |
|---|---|---|
| `HttpError` | A request refused by policy or failed: host, scheme, redirect, size cap, status or transport | done |
| `HttpError(message, status, retry_after, code)` | A refused or failed request; keeps the HTTP status, a server's Retry-After seconds and its error code. | done |
| `ERROR_CODE`, `_error_code(body) -> str \| None` | Return error.code from a JSON error body when it is a short snake_case token, else None. | done |
| `_seconds(value) -> float \| None` | Return a Retry-After value in seconds; an HTTP date or junk gives None. | done |
| `get_bytes(url, *, allowed_hosts, max_bytes, timeout_s, redirects, transport) -> bytes` | GET url under the policy and return the body, at most max_bytes | done |
| `post_json(url, body, *, headers, allowed_hosts, max_bytes, timeout_s, transport) -> Any` | POST body as JSON under the policy, never following a redirect; return the decoded answer. | done |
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

## scripts/ui_check.py

Browser check of the web app on one stored run: page overflow, focus rings and 44px targets, read only (D78). Drives the installed Edge through Playwright; needs `guardian ui` running.

| Name | Purpose | Status |
|---|---|---|
| `PAGES`, `WIDTHS`, `TARGET` | Run pages checked, the 360 and 1440px viewports, the 44px minimum | done |
| `SMALL`, `FOCUS` | Page scripts: visible controls under 44px (an `::after` hit area counts, inline text links exempt); the focused element and whether it shows a ring | done |
| `top_finding(base, run) -> str or None` | Return the highest-scored finding id in the run's s4 file, or None before s4. | done |
| `watch(page, out)` | Record each uncaught page error into out. | done |
| `check_page(page, url, shot) -> list[str]` | Open url and return its problems: page-wide horizontal scroll and controls under 44px. | done |
| `tab_walk(page, url, stops) -> list[str]` | Tab through url from the top; return the stops that show no focus ring. | done |
| `main(argv) -> int` | Check every run page at 360px and 1440px in light and dark; print problems; exit 1 if any. | done |

## guardian/core/sandbox.py

Docker: doctor checks (CLI, daemon, permissions, pinned pulls) and the hardened docker run (s6, relock).

| Name | Purpose | Status |
|---|---|---|
| `Check` | One doctor check: its name, whether it passed and a one-line detail | done |
| `find_docker() -> Path \| None` | Return the docker CLI on PATH, or None | done |
| `_docker_env() -> dict` | Pass DOCKER_HOST through when set, since the clean env otherwise drops how to reach the daemon | done |
| `docker_checks(images, docker, run) -> list[Check]` | Check the docker CLI, the daemon and each pinned image pull, stopping at the first blocking failure | done |
| `WORK`, `USER`, `TMPFS`, `SOCKET_PARTS`, `DOCKER_RUN_ERROR` | Container mount point, non-root uid:gid, the writable tmpfs, refused mount sources, docker run's own error code 125 | done |
| `Box` | One sandboxed command: tools.lock image key, argv, network on or off, folder under /work, env. | done |
| `BoxResult` | A sandboxed command's outcome: pass, fail or not_run, a one-line note, the log, whether it ran. | done |
| `Boxer` | The runner type s6 and relocks take (`run_box`, or a scripted one in tests). | done |
| `docker_cmd(docker, image, box, work, limits) -> list[str]` | Return the hardened docker run argv for box with work mounted at /work (DESIGN.md section 9, D46). | done |
| `run_box(box, work, limits, docker, run, images) -> BoxResult` | Run box in the hardened container; not_run "Docker not installed" without a docker CLI. | done |

## guardian/packages/__init__.py

Ecosystem plugin folders; empty in phase 1 (DESIGN.md section 5: may be empty).

## guardian/cli.py

Command line entry point: guardian run, step, doctor and ui (more commands arrive with their phases).

| Name | Purpose | Status |
|---|---|---|
| `doctor_checks() -> list[sandbox.Check]` | Run every environment check: Python, git, pinned scanner binaries, then Docker and pinned images. | done |
| `cmd_doctor(_) -> int` | Print one line per check and return 1 if any failed. | done |
| `cmd_run(args) -> int` | Run every step on the target, printing one line per step as it finishes; 0 when s1 to s4 are ok. | done |
| `cmd_run.show(e)` | Print a finished step's summary and notes. | done |
| `cmd_step(args) -> int` | Run s6 on an A2-approved set of an existing run, then refresh the report; exit 0 only for VERIFIED. | done |
| `cmd_ui(args) -> int` | Serve the API for runs/ and the built frontend on 127.0.0.1 until stopped. | done |
| `main(argv) -> int` | Parse argv and run the chosen command. | done |

## tests/fixtures/plugins/toyeco/__init__.py (test infrastructure)

Made-up ecosystem for the contract tests: reads toy.lock lines name==version (no Syft cataloger).

| Name | Purpose | Status |
|---|---|---|
| `ToyEco` | A plugin that exists only in this folder; nothing outside it knows the ecosystem | done |
| `ToyEco.inventory(ctx, components)` | Add one component per toy.lock line; Syft knows nothing about this format | done |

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

## guardian/core/fetch.py

Registry metadata and archives through core/http.py, cached, checked against registry hashes; never run.

| Name | Purpose | Status |
|---|---|---|
| `FetchError` | A registry query or download failed or was refused, or an archive did not match its hash. | done |
| `parse_sri(value) -> dict[str, str]` | Return {algorithm: hex} from an SRI string ("sha512-<b64> sha1-<b64>"); bad parts dropped. | done |
| `compare(lock, registry) -> tuple[Verdict, str \| None]` | Compare at the strongest algorithm both sides have; a sha1-only match is weak, never a tamper sign. | done |
| `registry_json(url, cache, http_cfg, transport) -> Any` | GET registry metadata once per URL; later calls read the copy under cache/meta/ (D63). | done |
| `download(ref, cache, http_cfg, transport) -> Path` | Download ref.url into cache/archives/ if its registry hash matches; never unpacked here. | done |
| `fetched(name, version) -> str` | Return raw/-relative fetched/<name>@<version>.tgz: the run's copy agent tools may read (R4). | done |
| `_get(url, http_cfg, transport) -> bytes` | GET url under the [http] policy; a refusal or failure becomes FetchError. | done |

## guardian/packages/npm/__init__.py

npm plugin: lockfile inventory, signals, .npmrc leaks, archive refs, reachability, plans, sandbox.

| Name | Purpose | Status |
|---|---|---|
| `Npm` | npm and package-lock.json projects; yarn and pnpm lockfiles stay with Syft's generic inventory. | done |
| `_private(ctx, name) -> bool` | Return whether name's scope maps to its own registry in an .npmrc; it is never queried (D63). | done |
| `Npm.archive_ref(ctx, name, version) -> ArchiveRef` | Tarball URL and registry hashes for name@version; private scopes are never queried (D63). | done |
| `Npm.base_version(ctx, name, version) -> tuple[str \| None, str]` | The base ref's lockfile version when it differs, else the release before version (D75). | done |
| `Npm.locks(ctx) -> list[inventory.Lock]` | Parse the lockfiles s1 routed to this plugin; npm-shrinkwrap.json wins over package-lock.json. | done |
| `Npm.inventory(ctx, components) -> PluginInventory` | Add direct, dev, lock lines, bundled origin, edges and gaps from each lockfile. | done |
| `Npm.signals(ctx, components) -> PluginSignals` | Typosquat, install scripts, non-registry sources and registry integrity per lockfile entry. | done |
| `Npm.build_file_signals(ctx, path, text, target) -> list[Signal]` | npm install where npm ci belongs. | done |
| `Npm.leaks(ctx, paths) -> list[Secret]` | Literal credentials in .npmrc files. | done |
| `Npm.archive_ref(ctx, name, version) -> ArchiveRef` | Tarball URL and registry hashes for name@version. | done |
| `Npm.reachability(ctx, components) -> dict[str, Reachability]` | Import search over the app's own source files. | done |
| `Npm.plan_fix(ctx, name, versions, to) -> Fix` | package.json dependency edits, overrides for transitive copies. | done |
| `Npm.version_key(version) -> tuple[tuple[int, int \| str], ...]` | Semver order: prereleases below their release. | done |
| `Npm.refresh_lock(ctx, changed) -> Relock` | npm install --package-lock-only in the sandbox, .npmrc moved aside, scripts off. | done |
| `Npm.test_plan(ctx) -> list[SandboxPlan]` | npm ci with scripts off, build when scripted, npm test offline when written. | done |
| `Npm.agent_tools(ctx) -> list[AgentTool]` | find_imports and find_call_sites over the app's own source files. | done |
| `Npm.vendor_dirs` | `detect.INSTALLED`: `node_modules`, `bower_components`; the base `kind_of` skips files under them. | done |

## guardian/packages/npm/detect.py

npm file routing: installed-package folders whose files are never project manifests.

| Name | Purpose | Status |
|---|---|---|
| `INSTALLED` | `node_modules`, `bower_components`. | done |

## guardian/packages/npm/inventory.py

Read package-lock.json and npm-shrinkwrap.json: direct and dev, edges, lock lines, bundled origin.

| Name | Purpose | Status |
|---|---|---|
| `Entry` | One package in a lockfile at one install path ("node_modules/a/node_modules/b"). | done |
| `Lock` | One parsed lockfile: its root, workspace members and installed entries by install path. | done |
| `purl(name, version) -> str` | Return the npm purl the way Syft writes it: scope "@" as %40, version unencoded. | done |
| `key_lines(text) -> dict[tuple[str, ...], int]` | Return the 1-based line of every object key in a JSON text, by key path (arrays add no step). | done |
| `_entry(key, data, line) -> Entry` | Build an Entry from a v2/v3 packages record. | done |
| `root_deps(record) -> dict[str, bool]` | Return direct dependency names from a package.json-shaped record, True when only in devDependencies. | done |
| `parse(rel, text, manifest, manifest_path) -> Lock` | Parse one lockfile (v1 nested dependencies, v2 and v3 packages); manifest is its package.json. | done |
| `_walk_v1(deps, prefix, at, lines, lock) -> None` | Add v1 nested dependencies by install path; their requires become edges. | done |
| `resolve(lock, from_key, dep) -> Entry \| None` | Return the entry Node loads for dep from from_key: the nearest node_modules on the way up. | done |
| `read_locks(snapshot, rel_paths) -> list[Lock]` | Parse each lockfile in rel_paths with the package.json beside it. | done |
| `build(locks, components, evidence) -> PluginInventory` | Merge lockfile facts into Syft's components; add lockfile-only packages, edges and gaps. | done |
| `_edges(lock, key, src, deps, edges, gaps, label) -> None` | Add src -> resolved dependency edges; a required dependency the lockfile lacks is a gap. | done |
| `_declared(c, lock) -> None` | Add the package.json that declares a root or direct package to its locations (B-035). | done |
| `_touch(by_purl, key, name, version, path, line, ev) -> Component` | Return the component for key, created when Syft has none; record the lockfile, line and evidence. | done |

## guardian/packages/npm/signals.py

npm package signals: typosquat, install scripts, non-registry source, integrity against the registry.

| Name | Purpose | Status |
|---|---|---|
| `popular() -> frozenset[str]` | Return the high-impact package names from data/popular.txt (D62). | done |
| `distance(a, b, limit) -> int` | Edit distance with adjacent swaps (optimal string alignment); returns limit + 1 once past limit. | done |
| `lookalikes(name, max_distance) -> list[str]` | Return popular names within the typosquat distance of name; none when name is itself popular. | done |
| `_signal(ctx, rule, lock, line, detail, comp, extra) -> Signal` | Build one package signal with an evidence record pointing at the lockfile entry. | done |
| `private_scopes(ctx) -> set[str]` | Return scopes any .npmrc in the snapshot maps to its own registry; they are never queried (D63). | done |
| `signals(ctx, locks, components, archive_ref) -> PluginSignals` | Check every lockfile entry; registry queries follow the D63 privacy rule and are counted. | done |
| `published_after(ctx, name, near) -> list[str]` | Keep the popular names published before name; a name cannot copy a later one, unknown dates keep it. | done |
| `_foreign_source(e, registries) -> str \| None` | Return the host (or spec) an entry comes from when it is not a configured registry, else None. | done |

## guardian/packages/npm/build_files.py

build_file_signals: npm install where npm ci belongs, in Dockerfiles and CI workflows.

| Name | Purpose | Status |
|---|---|---|
| `install_lines(text) -> list[tuple[int, str]]` | Return (line, command) for each lockfile-ignoring npm install: no package names, not global. | done |
| `build_file_signals(ctx, path, text, target) -> list[Signal]` | Return one npm-install-not-ci signal per matching command in a Dockerfile or workflow. | done |

## guardian/packages/npm/leaks.py

npm leaks: credentials written into .npmrc files at HEAD (kind secret); the value is never kept.

| Name | Purpose | Status |
|---|---|---|
| `is_npmrc(path) -> bool` | Return whether path is an .npmrc outside installed packages. | done |
| `leaks(ctx, paths) -> list[Secret]` | Return one secret per credential line in each .npmrc among paths; values are read, never stored. | done |

## guardian/packages/npm/registry.py

archive_ref: tarball URL and published hashes for name@version from the configured npm registry.

| Name | Purpose | Status |
|---|---|---|
| `base_url(ctx) -> str` | Return the configured registry URL with one trailing slash. | done |
| `archive_ref(ctx, name, version) -> ArchiveRef` | Ask the registry for name@version; raise FetchError when it fails or answers for another package. | done |
| `created(ctx, name) -> datetime \| None` | Return when name was first published on the registry (time.created), or None when unknown. | done |
| `previous_release(ctx, name, version, key) -> str \| None` | Return the highest published version below version in key order (D75); None when there is none. | done |

## guardian/packages/npm/reachability.py

npm reachability: app imports give R1; a direct dependency never imported is R0 (D61).

| Name | Purpose | Status |
|---|---|---|
| `package_of(specifier) -> str \| None` | Return the package a module specifier loads, or None for relative, absolute and node: built-ins. | done |
| `app_files(root) -> list[str]` | Return the app's own source files under root: no installed packages, no minified bundles. | done |
| `import_sites(root) -> dict[str, list[str]]` | Return package name -> "file:line" sites that require or import it. | done |
| `reachability(ctx, components, top) -> dict[str, Reachability]` | R1 for the version an app import loads (top-level node_modules); R0 for an unimported direct one. | done |

## tests/fixtures/plugins/toyeco/__init__.py

Made-up ecosystem for the contract tests: reads toy.lock lines name==version (no Syft cataloger).

| Name | Purpose | Status |
|---|---|---|
| `ToyEco` | A plugin that exists only in this folder; nothing outside it knows the ecosystem. | done |
| `ToyEco.inventory(ctx, components) -> PluginInventory` | Add one component per toy.lock line; Syft knows nothing about this format. | done |

## guardian/packages/npm/rules.toml

Base values, patterns and thresholds for npm signal rules (`npm-typosquat`, `npm-install-script`, `npm-non-registry-source`, `npm-integrity-mismatch`, `npm-weak-integrity`, `npm-install-not-ci`), `[typosquat]` lengths, `[leaks]` .npmrc keys.

## guardian/packages/npm/knowledge.md

Ten npm facts for agent prompts (lockfile layout, dev and bundled flags, install scripts, registry trust, resolution, import search limits).

## guardian/packages/npm/data/popular.txt

17,338 high-impact npm names from `npm-high-impact` 1.13.0 (MIT), source and tarball integrity in the header (D62).

## tests/conftest.py (test infrastructure)

Test-wide guard: no test reaches the network, through httpx or a scanner's database download.

| Name | Purpose | Status |
|---|---|---|
| `no_network(monkeypatch)` | Patch httpx's real transport and the scanner database downloads for every test (testing.md). | done |

## guardian/core/llm.py

Model client: one chat interface, Groq, Gemini and DeepSeek adapters; keys from env or .env (D51).

| Name | Purpose | Status |
|---|---|---|
| `LlmError` | A model request failed, was refused by the HTTP policy, or came back malformed. | done |
| `NoKey` | The provider's API key is not set: agents are not_run (R11). | done |
| `OutputRejected` | The provider refused the model's own output (an OUTPUT_RETRY_CODES 400) after the retries. | done |
| `ToolCall`, `Message`, `ToolSpec`, `Reply` | Provider-neutral tool request, chat message, offered tool and answer (truncated when cut; `answered_by` names the model). | done |
| `Model` | What the harness calls: the real Client, the replay wrapper or a scripted test model. | done |
| `Provider`, `PROVIDERS` | Endpoint, key variable and wire format of groq, deepseek and gemini. | done |
| `read_key(var, env_file) -> str \| None` | Return var from the process environment, else from KEY=VALUE lines in .env, else None. | done |
| `RATE_LIMIT_RETRIES`, `RATE_LIMIT_WAIT_S` | HTTP 429 is waited out at most 3 times and 90 s in total (B-046). | done |
| `OUTPUT_RETRY_CODES`, `TOOL_USE_RETRIES` | A 400 for unparsable model output (`tool_use_failed`, `output_parse_failed`) gets one more try (B-048), then `OutputRejected` (B-076). | done |
| `Client.chat(messages, tools, *, max_tokens, temperature, timeout_s) -> Reply` | Send one request in the provider's wire format and parse the answer; wait out rate limits. | done |
| `client(cfg, transport, role) -> Client` | Build the [agents] <role>_provider, <role>_model client (default: provider, model); NoKey: no key. | done |
| `Fallback(primary, fallback)` | Sends each request to the agent's own model and, if that fails, to the fallback (D70). | done |
| `_args(raw) -> dict` | Decode tool arguments; anything but a JSON object becomes {"_raw": text} for the guards to refuse. | done |
| `openai_body(...)`, `openai_reply(doc) -> Reply` | Chat-completions request body and answer (Groq, DeepSeek). | done |
| `gemini_body(...)`, `gemini_reply(doc) -> Reply` | generateContent request body (system message as systemInstruction) and answer. | done |

## guardian/agents/schemas.py

Agent output schemas (R6): no extra fields, enums, length caps; validated by code, never trusted.

| Name | Purpose | Status |
|---|---|---|
| `Output` | Base for agent outputs: unknown fields are refused. | done |
| `Claim` | One statement with the evidence ids it rests on and an optional exact quote from that evidence. | done |
| `Triage` | Triage Analyst: is this repo affected, under which conditions, with what impact. | done |
| `Challenge` | Challenger: agree or disagree with a triage, the counter-evidence, and checks still missing. | done |
| `Inspect` | Package Inspector: what the flagged package does, indicators with quotes, benign reasons, unknowns. | done |
| `Upgrade` | Upgrade Reviewer: how likely the plan breaks this app, the usages affected, checks to run. | done |
| `parse(schema, text) -> tuple[Output \| None, str \| None]` | Return (validated output, None) or (None, short reason); a ```json fence is allowed. | done |

## guardian/agents/claims.py

Claim checker (R7): cited ids must exist and belong to the finding; quotes must match stored evidence.

| Name | Purpose | Status |
|---|---|---|
| `Checked` | Claims that passed, and why each dropped one failed. | done |
| `LINE_NO`, `TYPOGRAPHIC` | Line-number prefixes and typographic dashes and quotes ignored by the quote match (B-051). | done |
| `evidence_text(rec) -> str` | Return the text a quote is matched against: data.text (line numbers removed), else the data as JSON. | done |
| `check(claims, allowed, store, *, safety) -> Checked` | Keep claims whose ids are allowed and stored and whose quote matches; safety needs other evidence. | done |

## guardian/agents/guards.py

Harness guards: tool allow-list (R3), path jail (R4), egress scan (R2), fixed budgets (R10).

| Name | Purpose | Status |
|---|---|---|
| `Refused`, `BudgetHit`, `Blocked` | Tool refusal (the call goes on), budget hit (status budget), egress failure (status blocked). | done |
| `Budget` | Per-call limits from [agents] plus the stage deadline; `turn()`, `tool()`, `used()` raise BudgetHit. | done |
| `estimate_tokens(messages) -> int` | Rough input size: 4 characters per token over contents and tool arguments. | done |
| `allow(name, allowed)` | Refuse a tool outside the agent's fixed list (R3). | done |
| `jail(rel, root) -> Path` | Resolve a relative path inside root; refuse absolute, '..', .git and escaping links (R4). | done |
| `cap(text, limit) -> str` | Cut text at limit characters and say so. | done |
| `egress(text) -> tuple[str, int]` | Mask with redact.mask, then with every Gitleaks hit; Blocked if it fails or a hit survives (R2). | done |
| `_scan(text) -> list[str]` | Return the values Gitleaks finds in text (memory only); Blocked when it cannot run. | done |

## guardian/agents/tools.py

Generic read-only agent tools: read_file, search_repo, get_path, get_evidence (R3, R4).

| Name | Purpose | Status |
|---|---|---|
| `_int(args, key, default) -> int` | Read a positive integer argument; Refused for anything else. | done |
| `read_file(ctx, args, vendor) -> ToolOut` | Return up to 200 numbered lines of a snapshot file; vendor-dir files are package text. | done |
| `search_repo(ctx, args, vendor) -> ToolOut` | Find a literal string in the app's text files (not .git or vendor dirs); at most 50 lines. | done |
| `get_path(ctx, args) -> ToolOut` | Return the shortest dependency path from a root to the package (purl) in this run's inventory. | done |
| `generic(allowed_evidence, vendor) -> list[AgentTool]` | Return the generic tools; get_evidence reads only the evidence this call may cite. | done |

## guardian/agents/specs.py

AgentSpec per agent: eligibility, tools, output schema, prompt, safety rule; limits from [agents].

| Name | Purpose | Status |
|---|---|---|
| `AgentSpec` | What one agent may see, call and return; the harness enforces every field. | done |
| `AgentSpec.prompt(boundary) -> str` | Return the system prompt with this call's data boundary filled in (R5). | done |
| `_vuln(p) -> bool` | Only dependency vulnerabilities go to triage; never secret or signal findings (R1). | done |
| `_signal(p) -> bool` | Signal findings; the orchestrator keeps only package signals, never CI or container ones (R1). | done |
| `_vuln_or_signal(p) -> bool` | The Challenger reviews triages and inspections. | done |
| `_actionable(p) -> bool` | Actionable plans with a target version; manual and secret plans get no review. | done |
| `_triage_safety(out, inputs) -> bool` | A 'not affected' triage argues for safety. | done |
| `_inspect_safety(out, inputs) -> bool` | A 'benign' inspection argues for safety. | done |
| `_review_safety(out, inputs) -> bool` | A 'low' breaking risk argues the upgrade is safe. | done |
| `_challenge_safety(out, inputs) -> bool` | Agreeing with 'no' or 'benign', or disputing 'yes' or 'suspicious', argues for safety. | done |
| `TRIAGE`, `CHALLENGER`, `INSPECTOR`, `REVIEWER` | The four agent specs. | done |

## guardian/agents/knowledge.py

Knowledge pack and tools of the plugin that owns a finding's purl type; empty for no plugin.

| Name | Purpose | Status |
|---|---|---|
| `owner(registry, purl) -> PackageType \| None` | Return the loaded plugin whose purl_types include the purl's type. | done |
| `pack(registry, purl) -> str` | Return the owning plugin's knowledge.md, or "" when there is none. | done |
| `plugin_tools(registry, ctx, purl) -> list[AgentTool]` | Return the owning plugin's agent_tools(); a failing hook gives none (rule 5). | done |

## guardian/agents/recorder.py

Agent call records under raw/agents/, the replay cache (R12) and one audit event per call (R13).

| Name | Purpose | Status |
|---|---|---|
| `request_hash(provider, model, messages, **extra) -> str` | SHA-256 over provider, model, messages (boundary blanked), settings: replay key, prompt hash. | done |
| `record(run, finding, name, doc) -> str` | Write raw/agents/<finding>/<name>.json once (then <name>-2, ...); return its path in raw/. | done |
| `audit_event(run, event)` | Append one event to audit.jsonl; an agent_call also goes to events.jsonl when the run keeps one. | done |
| `Replay` | Model wrapper: a request seen before returns the stored answer; otherwise ask inner and store it. | done |

## guardian/agents/harness.py

run_agent(spec, task, env): the only way agent work calls a model; enforces R2 to R7 and R10 to R13.

| Name | Purpose | Status |
|---|---|---|
| `Env` | Where agents run: the run context, plugins, the model (None: not_run, why_not says why), limits, per-agent `models`. | done |
| `_answered(call, reply)` | Note which model answered, once per model, in order of first use. | done |
| `Task` | One agent job: the finding, its inputs (untrusted text included) and the evidence it may cite. | done |
| `run_agent(spec, task, env) -> AgentResult` | Run one agent on one task; any failure stays in this result (R11) and is recorded and audited. | done |
| `REPAIR`, `FINAL` | The repair request (R6) and the last-turn request for the answer (B-049, and after a rejected output: B-076). | done |
| `_run(...)` | Wrap, mask, loop over model turns and tool calls, gate the schema, check claims; fills res. | done |
| `_tool(...) -> str` | Run one allowed tool, mask its output, store it as evidence; a refusal is reported to the model. | done |
| `_describe(env, eid) -> str` | Return "kind ref" for an evidence id the task may cite, or "missing". | done |

## guardian/agents/orchestrator.py

Plain-code orchestrator: who runs (R1), the Challenger rule, one rebuttal round, disputes shown (R9).

| Name | Purpose | Status |
|---|---|---|
| `task_inputs(p, v, s2, route) -> dict` | The task document for one finding: scanner facts plus the advisory text (data, R5). | done |
| `worst_case(agents) -> int` | Most agent calls one run can make: triage, inspections, challenges, rebuttals, reviews (D73). | done |
| `select(s4, agents) -> list[Priority]` | Top triage_top_n eligible findings by score, ties by id; secrets and signals never qualify (R1). | done |
| `challenged(opinions, agents) -> list[Opinion]` | Triaged findings the Challenger rule picks: 'no' first, then score at least the minimum or KEV. | done |
| `outcome(o) -> tuple[Outcome, str]` | Return (outcome, label shown after "AI opinion:"); code, not a model, names a dispute (R9). | done |
| `investigate(env, s2, s3, s4, run) -> list[Opinion]` | Triage the selected findings, challenge by rule, one rebuttal; no model decides. | done |
| `_cited(r) -> set[str]` | Evidence ids an agent's kept claims cite. | done |
| `_verdict(r) -> str \| None` | Return a challenge's verdict, or None without data. | done |
| `select_packages(s3, s4, agents) -> list[tuple[Priority, list[Signal]]]` | Top inspect_max flagged packages by their highest signal score; CI and container signals never (R1). | done |
| `select_plans(plans, s4, agents) -> list[Plan]` | Top review_max actionable plans: major upgrades first, then by highest finding score (D73). | done |
| `inspection_outcome(i) -> tuple[Outcome, str]` | Return (outcome, label) for an inspection; code, not a model, names a dispute (R9). | done |
| `inspect(env, s3, s4, challenges_left, run) -> list[Inspection]` | Inspect the chosen flagged packages; challenge 'benign' or high scores within the cap; one rebuttal. | done |
| `review(env, plans, s4, run) -> list[Review]` | Review the top review_max actionable plans (D73); plan code never reads the result (R8). | done |

## guardian/agents/packages.py

Inspector and Reviewer tasks: package archives fetched by code into raw/fetched/, never by an agent.

| Name | Purpose | Status |
|---|---|---|
| `CHANGELOG`, `CHANGELOG_LINES` | Top-level changelog file names (changelog, history, changes, releases) and the 400-line cut. | done |
| `package_name(purl) -> tuple[str, str \| None]` | Return (namespace/name, version) of a purl, as the registry spells the name. | done |
| `fetch_archive(env, plugin, name, version) -> tuple[str \| None, str]` | Fetch name@version via the plugin's archive_ref into raw/fetched/; return (evidence id, note). | done |
| `changelog(env, name, version) -> tuple[str \| None, str \| None]` | Store the archive's top-level changelog (first 400 lines) as package text; (evidence id, text). | done |
| `inspection_task(env, p, signals) -> tuple[Task, str \| None, str \| None]` | Fetch the flagged version and its base (D75); return the task, the base version and why it has none. | done |
| `review_task(env, plan, scores) -> Task` | The plan, its edits and the target archive's changelog (or why there is none) for the Reviewer. | done |

## guardian/agents/prompts/

`triage_analyst.md`, `challenger.md`, `package_inspector.md`, `upgrade_reviewer.md`: system prompts with the `{boundary}` placeholder, the data rule, the evidence id format with one valid and one invalid claim, and length caps per field.

## guardian/steps/s5_investigate.py

s5 investigate: AI opinions on selected findings, flagged packages and plans through the harness; never a score.

| Name | Purpose | Status |
|---|---|---|
| `default_model(cfg, role, replay) -> tuple[Model \| None, str]` | Return the role's client, the fallback behind it and the replay cache on top; or (None, why). | done |
| `role_models(cfg, replay) -> dict[str, Model]` | Return the per-agent models [agents] names (the Challenger's); agents without one use the default. | done |
| `investigate(run, cfg, registry, model, why_not) -> S5Result` | Run the agent stage within budget_s and write steps/s5.json; a crash here is failed, never a stop. | done |

## guardian/packages/npm/agent_tools.py

npm agent tools: imports and call sites in the app's own files; files and diffs of fetched archives (read-only).

| Name | Purpose | Status |
|---|---|---|
| `_package(args) -> str` | Read the package name argument. | done |
| `find_imports(ctx, args) -> ToolOut` | List the app files and lines that require or import the package. | done |
| `find_call_sites(ctx, args) -> ToolOut` | List lines that use a name bound to the package's import (x.f(...), f(...)); at most 50 lines. | done |
| `_archive(ctx, args, key) -> tuple[str, str, Path]` | Return (name, version, raw/fetched copy) for the package and version arguments; only fetched copies. | done |
| `_members(path) -> dict[str, int]` | Return {path: size} of a fetched archive; an unreadable archive is a refusal. | done |
| `_text(path, member) -> list[str]` | Return one archive file as lines; binary files are refused. | done |
| `list_package_files(ctx, args) -> ToolOut` | List the files and sizes of a fetched package archive (headers only, nothing unpacked or run). | done |
| `read_package_file(ctx, args) -> ToolOut` | Return up to 200 numbered lines of one file in a fetched package archive; prose is self-description. | done |
| `read_diff(ctx, args) -> ToolOut` | Return a unified diff of one file between the base and the inspected version (at most 200 lines). | done |
| `agent_tools() -> list[AgentTool]` | Return the npm tools offered to agents next to the generic ones. | done |

## tests/agents/eval/runner.py (test infrastructure)

Agent eval runner: each labelled case runs N times through run_agent; counts, never percentages.

| Name | Purpose | Status |
|---|---|---|
| `load(path) -> list[dict]` | Return the cases; a challenger case gets its base case's finding and files merged in. | done |
| `Outcome` | One run of one case: the answer, whether it matched the label, and the egress check. | done |
| `_purl_name(purl) -> str` | Return the display name of a purl (namespace/name). | done |
| `tgz(files) -> bytes` | Return an npm-style tarball: every file under package/. | done |
| `Registry` | npm registry answers for given packages: packument, version documents with sha512, tarballs. | done |
| `Registry.handle(request) -> httpx.Response` | Answer one registry or tarball request; anything else is 404. | done |
| `_repo(case, root) -> tuple[Run, Store, dict]` | Write the case repo (planted fake keys filled in) into a new run; return run, store, keys. | done |
| `_offline(run, store, cfg, reg) -> Ctx` | A Ctx whose registry is the case's mock and whose fetch cache is inside the run. | done |
| `_signal_priority(finding, score) -> Priority` | A signal priority for an eval case; agents never read scores back (R8). | done |
| `_package_case(case, root) -> tuple[Ctx, MakeTask, dict]` | Package Inspector case: a flagged npm package served by a mock registry with its earlier releases. | done |
| `_plan_case(case, root) -> tuple[Ctx, MakeTask, dict]` | Upgrade Reviewer case: an actionable plan; a mock registry serves its target archive and changelog. | done |
| `_build(case, root) -> tuple[Ctx, MakeTask, dict]` | Write the case repo and run state for the case's agent; return ctx, task maker, planted keys. | done |
| `_vuln_case(case, root) -> tuple[Ctx, MakeTask, dict]` | Triage or Challenger case: s2 with the finding's dependency path and its evidence. | done |
| `run_case(case, model, root, budget_s) -> Outcome` | Run one case once with model; an egress case also checks no planted value left the snapshot. | done |
| `evaluate(cases, model, root, runs, budget_s, models) -> dict` | Run every case runs times (models: per-agent overrides); return counts per agent, split; outcomes. | done |
| `lines(report) -> list[str]` | Return "matched the label in X of Y runs (model, date)" per agent and split. | done |
| `main(argv) -> int` | Run the eval on the live model (no replay cache: each run asks again), or record not_run; `--model` evaluates another id, `--agent` and `--split` pick the cases. | done |

## tests/agents/conftest.py (test infrastructure)

Scripted fake model and a small run for agent tests; no live model and no network (agents.md).

| Name | Purpose | Status |
|---|---|---|
| `Scripted` | Fake model: answer(messages, n) gives the n-th reply; every request is kept. | done |
| `final(doc)`, `call(name, **args)`, `script(*replies)` | A final JSON answer, one tool request, replies in order. | done |
| `last_evidence(messages) -> str` | Return the evidence id the last tool result started with. | done |
| `Bench`, `make_bench(tmp)`, `bench` fixture | A run with app.js in the snapshot and two evidence records (the finding's and another's). | done |
| `task_doc(user) -> dict` | Unwrap the JSON document between the boundary lines of a user message. | done |
| `cite_first(messages, n) -> Reply` | Answer citing the first evidence id the task lists (triage 'yes', challenger 'agree'). | done |

## guardian/core/edits.py

Apply plan Edit kinds (json_set, replace_line) to files under a root, refusing stale or escaping edits. `toml_set` (DESIGN.md section 5) waits for a plan that edits TOML (phase 6).

| Name | Purpose | Status |
|---|---|---|
| `EditError` | An edit that cannot apply: file missing, path outside the root, or the file changed since planning. | done |
| `_target(root, rel) -> Path` | Return root/rel, refusing absolute paths and paths that leave root. | done |
| `_indent(text) -> str \| int \| None` | Return the first indented line's indent (tab or N spaces); None for a one-line file, else 2. | done |
| `json_get(doc, path) -> Any` | Return the value at path, or None when any key on the way is absent. | done |
| `_json_set(text, e) -> str` | Set e.path to e.value; the current value must equal e.old (None: absent); parents are created. | done |
| `_replace_line(text, e) -> str` | Replace line e.line when it equals e.old, keeping the file's line endings. | done |
| `APPLY` | Edit kind to its function (typed table, no dispatch by string lookup elsewhere). | done |
| `apply(root, edits) -> list[str]` | Apply edits in order under root and return the changed files; any refused edit raises EditError. | done |

## guardian/steps/s5_plans.py

s5 plans: one plan per vulnerable package, manual plans for what v1 cannot edit and for secrets. Writes steps/plans.json; code only, no agent output (R8).

| Name | Purpose | Status |
|---|---|---|
| `ROTATE_REASON`, `ROTATE_HISTORY_REASON`, `NO_FIX`, `NO_SINGLE_FIX` | Manual plan reasons: secret at HEAD, secret in history only, no published fix, no single version fixes every advisory. | done |
| `plan_hash(plan) -> str` | Return the SHA-256 of the plan's intent: kind, package, from and to versions, targets and edits. | done |
| `fixes(candidate, fixed_in, key) -> bool` | True when candidate is past a fix and no later fix shares its major (fixed_in only, no ranges). | done |
| `lowest_fix(installed, fixed_ins, key) -> str \| None` | Return the lowest published fix, never below an installed version, that fixes every advisory. | done |
| `_plugin_for(registry, purl_type) -> PackageType \| None` | Return the plugin declaring this purl type, or None. | done |
| `_package_plan(ctx, registry, name, purl_type, vulns, res) -> Plan` | Build one package's plan from its vulnerabilities; the plugin's plan_fix supplies the edits. | done |
| `_secret_plan(s) -> Plan` | Return the manual plan for one committed secret: never fixed automatically (design rule 8). | done |
| `build(ctx, registry, s2, s3, res) -> list[Plan]` | Group vulnerabilities by package (purl type and name) and add one manual plan per secret. | done |
| `plans(run, cfg, registry) -> PlansResult` | Write steps/plans.json from s2 and s3; not_run when s3 found nothing to plan from. | done |

## guardian/packages/npm/remedy.py

npm plan_fix: package.json dependency edits and overrides for transitive copies, one plan per package.

| Name | Purpose | Status |
|---|---|---|
| `SPEC` | A registry version spec a plan may rewrite: exact, ^ or ~ (ranges, tags, git and file specs are manual). | done |
| `OVERRIDES_NOTE` | Plan note: overrides need npm 8.3 or later. | done |
| `SEMVER` | A semver 2.0.0 version: core, optional prerelease and build metadata. | done |
| `version_key(version) -> tuple[tuple[int, int \| str], ...]` | Semver 2.0.0 order: a prerelease sorts below its release (B-057); non-semver falls back to generic. | done |
| `plan_fix(ctx, locks, name, versions, to) -> Fix` | Edit each package.json whose lockfile installs name at a listed version; else a manual reason. | done |

## guardian/steps/gate_a.py

Gate A support: plan conflicts, standing decisions and the A2 set (edits, one relock, diff, set_hash). Reads approvals.json; never writes it (design rule 6).

| Name | Purpose | Status |
|---|---|---|
| `APPROVALS`, `SETS` | `approvals.json` at the run root; sets under `raw/sets/`. | done |
| `GateError` | A gate precondition that does not hold (no approved plans, unknown set). | done |
| `read_approvals(run) -> Approvals` | Return approvals.json, or no decisions when the file does not exist yet. | done |
| `standing(approvals) -> dict[tuple[str, str], Approval]` | Return the latest decision per (gate, target); later decisions replace earlier ones. | done |
| `approved_plans(plans, approvals) -> list[Plan]` | Return actionable plans whose standing A1 decision is approve on their current plan_hash. | done |
| `conflicts(plans) -> list[list[str]]` | Return plan id pairs that change one package: same plugin and name, or one key set two ways (D16). | done |
| `set_hash(s) -> str` | Return the SHA-256 over plan ids and hashes, the combined patch, every file and the relock flags. | done |
| `set_dir(run, set_id) -> Path` | Return raw/sets/<id>/ (write-once set record, patch and files). | done |
| `read_set(run, set_id) -> PlanSet` | Return raw/sets/<id>/set.json; GateError when the set does not exist. | done |
| `stored_hash(run, s) -> str` | Recompute set_hash from the stored patch and files, so an edited file on disk changes it. | done |
| `_next_id(run) -> str` | Return the next free set id A0001, A0002, ... | done |
| `_copy_src(src, dest)` | Copy the snapshot without .git into a fresh throwaway folder. | done |
| `_diff(src, work, rels) -> str` | Return one unified diff of every changed file, a/ and b/ prefixed like git. | done |
| `build_set(run, cfg, registry) -> PlanSet` | Build the next set from A1-approved plans: apply edits, relock once per plugin, store files, diff. | done |

## guardian/api/__init__.py

HTTP API under /api: Gate A approval routes (phase 5) and run routes (phase 7).

## guardian/api/app.py

Local FastAPI app: run and Gate A routes under /api, and the built frontend at every other path.

| Name | Purpose | Status |
|---|---|---|
| `LOCAL_HOSTS` | Host header allow-list (DNS rebinding): 127.0.0.1 and localhost only. | done |
| `FRONTEND` | `frontend/dist`: npm run build output, served by guardian ui. | done |
| `create_app(runs_dir, cfg, registry, runner, frontend) -> FastAPI` | Return the app serving runs_dir, and frontend when given; config and plugins default when not given. | done |
| `_serve_frontend(app, dist)` | Serve files from dist; any other path outside /api gets index.html so the router can handle it. | done |
| `_serve_frontend.page(path)` | Return the built file at path, else index.html; unknown /api paths stay 404. | done |

## guardian/api/routes_approval.py

Gate A1 and A2 routes: the only code that records an approval (design rule 6), each with an audit event.

| Name | Purpose | Status |
|---|---|---|
| `RUN_ID`, `_LOCK` | Run id format; one writer at a time (sync routes run in a thread pool). | done |
| `Body` | Common decision fields: unknown fields refused, a non-blank name required. | done |
| `_named(v) -> str`, `Name` | Refuse a blank name: every approval and every consent carries who gave it; `Name` is the stripped, non-blank field type. | done |
| `PlanDecision` | A1: decide one plan by the plan_hash the reviewer saw. | done |
| `SetDecision` | A2: decide one set by the set_hash the reviewer saw. | done |
| `run_or_404(request, run_id) -> Run` | Return the run, 404 for a malformed or unknown id (no path from the URL reaches the disk). | done |
| `_plans(run) -> list[Plan]` | Return steps/plans.json plans; 409 when the plan step has not run. | done |
| `_record(run, gate, target, digest, decision, by) -> Approval` | Append the decision to approvals.json and the audit chain. | done |
| `gates(run_id, request)` GET `/runs/{id}/gates` | Return plans, conflicts, standing decisions and sets: what A1 and A2 show. | done |
| `decide_plan(...)` POST `/runs/{id}/plans/{pid}/decision` | A1: record a decision on one plan; refused for a changed hash, a manual approve or a conflict. | done |
| `make_set(...)` POST `/runs/{id}/sets` | Build the A2 set from the A1-approved plans (not an approval); its status says if A2 may approve it. | done |
| `get_set(...)` GET `/runs/{id}/sets/{sid}` | Return one set with its combined diff (lockfile included) and set_hash. | done |
| `decide_set(...)` POST `/runs/{id}/sets/{sid}/decision` | A2: record a decision on a set; refused for a changed set, an unprepared lockfile or a withdrawn A1. | done |
| `_set(run, set_id) -> PlanSet` | Return the set, 404 for a malformed or unknown id. | done |
| `_set_view(run, s) -> dict` | Return the set record with its patch text. | done |

## guardian/api/routes_runs.py

Run routes: start a run in the worker; read runs, step files, events (SSE), evidence, raw and reports.

| Name | Purpose | Status |
|---|---|---|
| `router`, `STEP`, `POLL_S` | Run router; step names served; seconds between events.jsonl reads. | done |
| `RunRequest` | POST /runs body: what to analyse and who consents; unknown fields refused. | done |
| `_worker(request, run, body)` | Run every step on run; the runner records its own failure events, active marks it live meanwhile. | done |
| `start_run(body, request)` POST `/runs` | Check the target (no fetch), make the run folder and queue it; 422 for a refused target. | done |
| `_meta(root) -> RunMeta | None` | Return run.json, None before s1 writes it. | done |
| `state_of(run_id, events, meta, active) -> str` | Return queued, running, finished, failed, interrupted (no live worker, no end) or incomplete. | done |
| `summary(root, active) -> dict` | Return one run's id, target, times, state, and per-step status, counts and summary. | done |
| `_DESCRIBED`, `_described(root, step) -> dict` | Return counts and summary from steps/<step>.json for a step with no event (cached by file time); {} if unreadable. | done |
| `list_runs(request)` GET `/runs` | Return every run under runs/, newest first. | done |
| `get_run(run_id, request)` GET `/runs/{id}` | Return one run's summary; 404 for an unknown or malformed id. | done |
| `get_step(run_id, step, request)` GET `/runs/{id}/steps/{step}` | Return steps/<step>.json as stored; 404 before the step has written it. | done |
| `_sse(event) -> str` | Format one event as a server-sent event block. | done |
| `stream(root, active, poll_s) -> Iterator[str]` | Yield events.jsonl events in file order until run_finished; older runs replay run.json. | done |
| `events(run_id, request)` GET `/runs/{id}/events` | Stream the run's events as text/event-stream, from the first, closing after run_finished. | done |
| `get_paths(run_id, request, purl)` GET `/runs/{id}/paths` | Return the shortest dependency path (core/report.py paths) to purl, else to each purl s3 names. | done |
| `get_evidence(run_id, eid, request)` GET `/runs/{id}/evidence/{eid}` | Return one evidence.jsonl record; 404 for an unknown id. | done |
| `get_raw(run_id, name, request)` GET `/runs/{id}/raw/{path}` | Return one file under raw/ (tool output as written once); 404 outside raw/ or missing. | done |
| `get_report(run_id, ext, request)` GET `/runs/{id}/report.{html,json}` | Return report.html or report.json; 404 before s8 has written it. | done |
| `_model_roles(agents) -> list[dict]` | Return each agent role's configured provider and model; the fallback only when its model is set. | done |
| `tokens_today(runs_dir, today) -> list[dict]` | Sum agent calls and tokens per provider and model over today's (UTC) runs from their steps/s5.json. | done |
| `settings(request)` GET `/settings` | Return providers with key presence (never a value), models, tokens used today, PR and Docker. | done |
| `preflight(target, request)` GET `/preflight` | Return what a run on target would fetch and send, from config alone; nothing is fetched here. | done |

## guardian/steps/sequence.py

Step order of one run (s1 to s8, plans before s5) with progress events in runs/<id>/events.jsonl.

| Name | Purpose | Status |
|---|---|---|
| `STEPS`, `MODELS`, `Emit`, `Work` | Step order; result model per step file; event callback type; one step's work returning status, counts, summary, notes. | done |
| `run_all(target, consent_by, cfg, ref, base_ref, runs_dir, run, emit) -> tuple[Run, dict]` | Run every step on target and return the run and each step's status; a raising step skips to s8. | done |
| `run_all.send(event)` | Write event to the run and pass it to emit. | done |
| `run_all.s1() ... s8()`, `run_all.plans()` | One step's call with its counts and one-line summary (s6 waits for Gate A2; s8 always runs). | done |
| `describe(step, r) -> tuple[dict, str]` | Return a step result's headline counts and one-line summary, for events and older runs alike. | done |

## guardian/packages/npm/sandbox.py

npm in the sandbox: .npmrc moved aside, relock with scripts off, npm ci, optional build, offline tests.

| Name | Purpose | Status |
|---|---|---|
| `IMAGE`, `SKIP_DIRS`, `NO_TEST`, `REGISTRY_LINE`, `ENV` | tools.lock image key; folders never holding a project; npm's default test script; registry lines in .npmrc; container env on the tmpfs | done |
| `_registry(ctx) -> str` | Return the configured npm registry URL. | done |
| `_flags(ctx) -> tuple[str, ...]` | Flags on every npm run: configured registry, no user config, no scripts, no audit or fund calls. | done |
| `move_npmrc(root) -> list[str]` | Move every .npmrc under root out of the tree; return findings naming each file and registry host. | done |
| `_lockfile(root, folder) -> str` | Return the lockfile npm writes in folder: npm-shrinkwrap.json when present, else package-lock.json. | done |
| `refresh_lock(ctx, changed, box) -> Relock` | Relock each changed package.json folder once in the sandbox (network on, scripts off). | done |
| `test_plans(ctx) -> list[SandboxPlan]` | One plan per package.json beside a lockfile: npm ci, build when scripted, npm test when written. | done |

## guardian/steps/s6_sandbox.py

s6 sandbox: apply the A2-approved set as is, install, build, test, rescan on s3's snapshot; code verdict. Writes steps/s6.json; never regenerates the lockfile (D38); a missing snapshot is not_run, no other (D20).

| Name | Purpose | Status |
|---|---|---|
| `verdict(checks) -> Verdict` | FAILED if any check fails; PARTIAL if any is not_run or warn, or there are none; else VERIFIED. | done |
| `Comparison` | Before and after advisories: fixed only when a tool that reported it before ran after (D21). | done |
| `_package(purl) -> tuple` | Return (type, namespace, normalised name): the package without its version. | done |
| `compare(before, after, ran_after) -> Comparison` | Match s3 vulnerabilities to rescan records by package and any shared advisory id. | done |
| `_refuse(run, res, why) -> S6Result` | Write s6 as not_run with the reason; nothing was installed or scanned. | done |
| `_finish(run, res) -> S6Result` | Write steps/s6.json and record the status; the verdict leads the notes the report shows. | done |
| `_approved(run, s) -> str \| None` | Return why the set may not run; None when A2 approved this set_hash and the files still match it. | done |
| `apply_set(run, s, dest) -> S6Check` | Fresh copy of the snapshot plus the set's stored files byte for byte; fail when any copy differs. | done |
| `run_plan(run, cfg, plan, work, tag, expected, box) -> list[S6Check]` | Install (network on, scripts off), optional build, tests (network off); logs in raw/sandbox/. | done |
| `install_and_test(run, cfg, registry, names, work, tag, expected, box)` | Each plugin's sandbox plans on work: install, build, tests; not_run when a plugin has none. | done |
| `retry_each(run, cfg, registry, plans, tag, box) -> dict[str, Verdict]` | After FAILED: each plan alone with its own relocked lockfile (never shipped, no approval). | done |
| `rescan(run, cfg, s3, scan_dir, tag)` | Scan the applied copy with Syft, Grype and OSV-Scanner on s3's recorded snapshot only. | done |
| `_rescan_check(base, cmp, targeted) -> S6Check` | Fail when a targeted advisory remains; warn when one is unconfirmed or a new advisory appears. | done |
| `_attempt(run, set_id) -> str` | Return the first <set>-<n> no work copy, rescan folder or log uses (raw/ is write-once, B-064). | done |
| `validate(run, cfg, registry, set_id, box) -> S6Result` | Run s6 for one set: refuse unless A2 approved its exact hash; otherwise checks, comparison, verdict. | done |
| `not_run(run, why) -> S6Result` | Record s6 as not_run with the reason (no approved set, Docker missing). | done |

## guardian/packages/python/__init__.py

Python plugin: requirements, PEP 621, Pipfile inventory; index leaks, imports, pin plans, sandbox.

| Name | Purpose | Status |
|---|---|---|
| `Python` | pip requirements files; pyproject.toml, Pipfile and lockfiles are inventoried, never edited, in v1. | done |
| `Python.kind_of(rel_path) -> FileKind \| None` | Route manifests and lockfiles, any .txt in requirements/, never files under vendor_dirs. | done |
| `Python.entries(ctx) -> list[inventory.Entry]` | Dependency entries of the manifests s1 routed here; -r includes are followed once. | done |
| `Python.inventory(ctx, components) -> PluginInventory` | Direct flags and lines on Syft's pins, pins Syft does not read added, unpinned entries as gaps. | done |
| `Python.leaks(ctx, paths) -> list[Secret]` | Index URLs with credentials in pip config, requirements, Pipfile, pyproject; not in vendor_dirs. | done |
| `Python.reachability(ctx, components) -> dict[str, Reachability]` | Import search over the app's own .py files: R1 or unknown. | done |
| `Python.agent_tools(ctx) -> list[AgentTool]` | find_imports and find_call_sites over the app's own .py files. | done |
| `Python.plan_fix(ctx, name, versions, to) -> Fix` | replace_line on == pins in requirements files; manual for every other source. | done |
| `Python.refresh_lock(ctx, changed) -> Relock` | Pins are the lock: pip config moved aside, index options stripped, no relock. | done |
| `Python.test_plan(ctx) -> list[SandboxPlan]` | pip install --user per requirements folder from the configured index; pytest when listed. | done |
| `Python.norm_name(name) -> str` | PEP 503 name. | done |
| `Python.version_key(version) -> tuple[tuple[int, int \| str], ...]` | PEP 440 order. | done |
| `Python.vendor_dirs` | `detect.INSTALLED`: site-packages, dist-packages, __pypackages__, .venv, venv, .tox, .nox. | done |

## guardian/packages/python/detect.py

Python file routing: requirements files by name or folder; installed copies are not project manifests.

| Name | Purpose | Status |
|---|---|---|
| `INSTALLED` | site-packages, dist-packages, __pypackages__, .venv, venv, .tox, .nox. | done |
| `is_requirements(rel_path) -> bool` | Return whether rel_path is a pip requirements file: requirements*.txt or any .txt in requirements/. | done |

## guardian/packages/python/inventory.py

Python inventory: pins from requirements files, PEP 621 pyproject.toml and Pipfile, gaps for the rest.

| Name | Purpose | Status |
|---|---|---|
| `Entry` | One dependency line: file, first line, text, PEP 503 name, pinned version or the reason it has none. | done |
| `norm(name) -> str` | PEP 503 name: runs of -, _ and . become one -, lowercased. | done |
| `parse_req(kind, file, line, text, dev) -> Entry` | Parse one PEP 508 requirement; == and === without a wildcard are pins, anything else gets a reason. | done |
| `_logical_lines(text) -> list[tuple[int, str]]` | Join backslash continuations, drop comments and blanks; each line keeps its first line number. | done |
| `requirements(root, rel, seen) -> list[Entry]` | Entries of one requirements file and the files it includes with -r; each file is read once. | done |
| `_line_of(lines, start, found) -> int` | Return the 1-based number of the first line from start where found(line) holds, else start + 1. | done |
| `pyproject(text, rel) -> list[Entry]` | Entries of [project] dependencies (prod) and optional-dependencies (dev unknown). | done |
| `pipfile(text, rel) -> list[Entry]` | Entries of [packages] (prod) and [dev-packages] (dev); "*" is unpinned, git and path not registry. | done |
| `build(entries, components, evidence) -> PluginInventory` | Mark Syft's pinned components direct with lines; add pins Syft missed; unpinned entries are gaps. | done |

## guardian/packages/python/reachability.py

Python reachability: an app import of a distribution's module gives R1; never R0 (import names differ).

| Name | Purpose | Status |
|---|---|---|
| `app_files(root) -> list[str]` | Return the app's own .py files under root: no virtual environments or installed packages. | done |
| `imports(text) -> list[tuple[int, str, list[str]]]` | Return (line, top-level module, names bound in the file) per import; relative imports skipped. | done |
| `import_sites(root) -> dict[str, list[str]]` | Return top-level module -> "file:line" sites that import it. | done |
| `modules_for(distribution) -> set[str]` | Module names a distribution is assumed to provide: its name with _ for -, and without "python-". | done |
| `sites_for(sites, distribution) -> list[str]` | Return the import sites of every module the distribution is assumed to provide. | done |
| `reachability(ctx, components) -> dict[str, Reachability]` | R1 when an app file imports the distribution's module; no entry otherwise (unknown, prior kept). | done |

## guardian/packages/python/agent_tools.py

Python agent tools: find_imports and find_call_sites over the app's own .py files (read-only).

| Name | Purpose | Status |
|---|---|---|
| `_package(args) -> str` | Read the distribution name argument. | done |
| `find_imports(ctx, args) -> ToolOut` | List the app files and lines that import the distribution's module. | done |
| `find_call_sites(ctx, args) -> ToolOut` | List lines calling a name bound by importing the distribution (x.f(...), f(...)); max 50 lines. | done |
| `agent_tools() -> list[AgentTool]` | Return the Python tools offered to agents next to the generic ones. | done |

## guardian/packages/python/leaks.py

Python leaks: index URLs with credentials in pip config, requirements, Pipfile, pyproject (secret).

| Name | Purpose | Status |
|---|---|---|
| `wants(path) -> bool` | Return whether path is a project file that can carry an index URL. | done |
| `credential(m) -> bool` | True when the URL carries a literal password, or a token as the user of an http(s) URL. | done |
| `leaks(ctx, paths) -> list[Secret]` | Return one secret per line holding an index URL with credentials; values are read, never stored. | done |

## guardian/packages/python/remedy.py

Python plan_fix: == pins in requirements files are rewritten; any other source is manual (Task 4).

| Name | Purpose | Status |
|---|---|---|
| `version_key(version) -> tuple[tuple[int, int \| str], ...]` | PEP 440 order; the first part is (epoch, major), which s5 reads as the major. Others: generic. | done |
| `_edit(ctx, e, to) -> Edit` | replace_line on the pin's first line: the version after == or === becomes to, the rest is kept. | done |
| `plan_fix(ctx, entries, components, name, versions, to) -> Fix` | Rewrite each requirements pin of name at a listed version; else the v1 reason for a manual plan. | done |

## guardian/packages/python/sandbox.py

Python sandbox: pip config moved aside, index options stripped, pip install --user, offline pytest.

| Name | Purpose | Status |
|---|---|---|
| `_walk(root) -> list[str]` | Return project files under root, skipping .git and installed-package folders. | done |
| `_hosts(text) -> str` | Return ' (index host, ...)' for the URLs or trusted hosts in text, never their credentials. | done |
| `move_pip_config(root) -> list[str]` | Move every pip.conf and pip.ini under root out of the tree; return findings naming each index host. | done |
| `requirement_files(root) -> list[str]` | Return every requirements file under root and each file they include with -r. | done |
| `strip_index_options(root) -> tuple[list[str], list[str]]` | Remove index and find-links lines from every requirements file; return changed files and findings. | done |
| `refresh_lock(ctx, changed) -> Relock` | No relock: pins are the lock; pip config moved aside and index options stripped in the set's copy. | done |
| `test_plans(ctx) -> list[SandboxPlan]` | One plan per folder with requirements*.txt: pip install --user, configured index, pytest if listed. | done |

## guardian/packages/python/knowledge.md

Nine Python facts for agent prompts (import names, PEP 503 names, pins, includes and hashes, pip config, sdist builds, locks, dynamic imports, PEP 440 order).
