# Review decisions for design v3.2

Two reviews of design v3.1 were checked claim by claim on 26 Nov 2026. Each row gives the claim, what was verified and where, the decision, and the section of `DESIGN.md` that changed.

**Decision values:**

| Value | Meaning |
|---|---|
| Accept | taken as proposed |
| Modify | taken in a different form, with the reason given |
| Reject | not taken, with the reason given |
| Already done | v3.1 covered it |

## Verified facts used by these decisions

| # | Fact | Evidence | Source |
|---|---|---|---|
| V1 | Gitleaks picks its config in this order: `--config`, then env `GITLEAKS_CONFIG`, then env `GITLEAKS_CONFIG_TOML`, then `.gitleaks.toml` in the target path, then the default. The in-repo file is used only when nothing earlier is set, and is not merged with `--config`. | `cmd/root.go` `initConfig`: `if cfgPath != "" { viper.SetConfigFile(cfgPath) }`; the source path is added only in the final else branch | github.com/gitleaks/gitleaks, README "Load Configuration" and `cmd/root.go` |
| V2 | Gitleaks has no `--no-config` flag | not in the README flag list or `cmd/root.go` | same |
| V3 | Gitleaks always loads `.gitleaksignore` from the scanned source root, from the `-i` path and from `<-i path>/.gitleaksignore`; `-i` defaults to `.` (the working directory). No flag disables the source-root file. | `cmd/root.go` `Detector()`: `if fileExists(filepath.Join(source, ".gitleaksignore")) { detector.AddGitleaksIgnore(...) }` | `cmd/root.go`, `detect/detect.go` |
| V4 | `--ignore-gitleaks-allow` disables `gitleaks:allow` comments | README help; `detect/detect.go`: `if !d.IgnoreGitleaksAllow && strings.Contains(finding.Line, gitleaksAllowSignature)` | same |
| V5 | The report can go to stdout with `-r -`, but the format must then be given with `-f json`, because format is inferred from the file extension | `cmd/root.go`: `"report file (use \"-\" for stdout)"` | `cmd/root.go` |
| V6 | Gitleaks `Finding` fields: `Line` is `json:"-"`. Exported to JSON: RuleID, Description, StartLine, EndLine, StartColumn, EndColumn, Match, Secret, File, SymlinkFile, Commit, Entropy, Author, Email, Date, Message, Tags, Fingerprint, Link (omitempty), Fragment (omitempty). | `report/finding.go` | `report/finding.go` |
| V7 | Gitleaks rules have no severity field (RuleID, Description, Entropy, SecretGroup, Regex, Path, Tags, Keywords, Allowlists, RequiredRules, SkipReport) | `config/rule.go` | `config/rule.go` |
| V8 | Gitleaks is feature-complete; future releases are security patches only | README: "Future releases will be security patches only." | README |
| V9 | OSV-Scanner reads `osv-scanner.toml` from the scanned file's directory. It can ignore vulnerabilities (`[[IgnoredVulns]]`) and ignore packages or their vulnerabilities (`[[PackageOverrides]]`). `--config=<file>` applies one file to everything and ignores all local `osv-scanner.toml` files. | "place an osv-scanner.toml file in the scanned file's directory"; "To override osv-scanner.toml files, pass the --config=/path/to/config.toml flag" | https://google.github.io/osv-scanner/configuration/ |
| V10 | Syft and Grype read config from the working directory (`./.syft.yaml`, `./.syft/config.yaml`; `./.grype.yaml`, `./.grype/config.yaml`), then home, then XDG; the first found is used. They do not read the scanned directory. Both accept `-c/--config`. Grype config supports `ignore` rules that hide matches. | "1. ./.syft.yaml - current working directory"; Grype `ignore: []` "a list of vulnerability ignore rules" | https://oss.anchore.com/docs/reference/syft/configuration/, https://oss.anchore.com/docs/reference/grype/configuration/ |
| V11 | `npm ci` exits with an error when the lockfile does not match `package.json`, instead of updating the lockfile. npm 7 originally did not enforce this; later versions do. Flags used to create the lockfile (for example `--legacy-peer-deps`) must also be passed to `npm ci`. | "If dependencies in the package lock do not match those in package.json, npm ci will exit with an error, instead of updating the package lock." | https://docs.npmjs.com/cli/v10/commands/npm-ci, https://github.com/npm/cli/issues/2701 |
| V12 | Chainguard says both the lockfile `resolved` entry and npm's `replace-registry-host` setting determine where npm downloads a tarball | search result summary of the page; the page itself was not opened in full | https://www.chainguard.dev/supply-chain-security-101/npm-supply-chain-attacks |
| V13 | OX Security calls KEV "reactive: it's based on known incidents" | page quote, checked 26 Nov 2026 | https://www.ox.security/academy/code-security/vulnerability-prioritization-beyond-cvss-epss-kev-and-reachability/ |

**Not verifiable here** (moved to phase 0 or to private notes):
- Syft 1.57.2 behaviours on the pinned version (phase 0 acceptance checks).
- The licences of the VulnBump cases (phase 0).
- Whether `gitleaks git` scans a clone that has no checked-out files (phase 0).
- The local repo state, commit and stash: checked locally earlier in this session; private notes only.

## Review 1

| ID | Suggestion | Verified | Decision | Change |
|---|---|---|---|---|
| R1-1 | Challenger on every "no" will exceed the budget; add a score or KEV threshold | Design logic: only triaged findings can produce a "no", and triage is limited to `top_n`, so v3.1 was bounded but unclear | **Modify** | Separate `triage_top_n` (5) and a Challenger rule: every triaged "no", plus triaged findings with score of at least `challenge_min_score` (65) or KEV-listed, hard-capped by `challenge_max` (5). The worst case per run is printed in the doc (§7, §10, D43). |
| R1-2 | The Gitleaks fallback copy is heavy; look for `--no-config`, else use a worktree or rsync | V1, V2, V3 | **Modify** | No `--no-config` exists (V2), but none is needed for `.gitleaks.toml`, because `--config` already wins (V1). `.gitleaksignore` cannot be switched off (V3). History scans therefore run on a `git clone --no-checkout --shared` of our snapshot: no working-tree files, shared objects, almost no I/O. Head-only scans use a sparse checkout that excludes `/.gitleaksignore`. A plain worktree would check the ignore file out again. (§3 Task 2b, D41) |
| R1-3 | Step numbering: PR is not a task in §2 | v3.1 §2 had six tasks; the pipeline has a PR step | **Accept** | §2 lists Task 6 Propose (optional, s7) and Task 7 Report (s8) |
| R1-4 | Python v1 must handle `pyproject.toml` and `Pipfile` gracefully | Routing by purl type would hand their components to the Python plugin | **Accept, extended** | The plugin claims all Python manifests so they are visible; inventory falls back to the base implementation for formats it does not parse; `plan_fix` returns a manual plan with a reason. Support matrix in the README. (§3 Task 4, §6) |
| R1-5 | Lockfile-mismatch `warn` UX at s6 | Superseded by R2-2: s6 no longer regenerates the lockfile | **Modify** | s6 installs the A2 lockfile as is; a mismatch makes `npm ci` fail, so the check is `fail` and the verdict FAILED. Gate B never appears; the UI shows the failing check and the packages named in the error, and returns to A2. (§3 Task 5, §4) |
| R1-6 | `guardian doctor` should check Docker before anything else | Design logic | **Accept, modified example** | `doctor` checks the daemon, permissions and pulls of sandbox images **pinned by digest**. The review's example `node:18-alpine` is a floating tag and Node 18 is past end of life, so it is not used. (§12 phase 0, §9, D46) |
| R1-7 | Check Gitleaks `Line` first in phase 0 | V6: `Line` is `json:"-"` on master | **Modify** | The wrapper keeps an allow-list of fields, so `Line`, or any field added later, is dropped regardless. Phase 0 still confirms on the pinned version. (§3 Task 2b, D40) |
| R1-8 | Log a warning for manifest-only ecosystems scanned offline | Offline mode loses transitive resolution (secondary source, in v3.1) | **Accept** | s3 records "transitive findings limited: offline snapshot, no lockfile" per affected manifest (§3 Task 5) |
| R1-9 | If the VulnBump licence is not permissive, use own fixtures | Licence not checked | **Accept** | Own labelled fixtures are the default; VulnBump cases are used only if their licence allows (§7 eval, phase 0) |
| R1-10 | Show the masked count as a protection, not an error | Design logic | **Accept** | Report and UI label: "N values masked before AI analysis" (§7 R14) |
| R1-11 | Phase 0 sequence: lock tools, hostile config, planted secret, fallback timing | Design logic | **Accept** | Merged into phase 0 (§12) with the config sweep from R2-1 |

## Review 2

| ID | Suggestion | Verified | Decision | Change |
|---|---|---|---|---|
| R2-0a | Keep the OX "reactive" wording | V13 | **Already done** | v3.1 already quotes "reactive" |
| R2-0b | Fix the Chainguard link | V12 | **Accept** | Sources now point to the npm supply-chain attacks page |
| R2-1 | Hostile-config rule is incomplete: `osv-scanner.toml`, Syft and Grype configs | V9, V10 | **Accept** | Rule 9 becomes a per-tool table. OSV-Scanner always gets our `--config`. Syft and Grype run with an empty working directory, empty HOME and XDG, and our `-c`. The clean environment drops tool variables. A config-sweep fixture plants a hostile config for each tool. (§4, §9, §11, D37) |
| R2-2 | s6 should install the approved lockfile as is, not regenerate it | V11 | **Accept** | s6 applies the A2 patch including the lockfile and runs `npm ci --ignore-scripts` with the recorded relock flags. The sandbox image uses an npm version that enforces the match check. `test_set_hash` becomes a hash check. (§3 Task 5, D38) |
| R2-3 | Drop `Match` and `Message` rather than mask them | V6 (also found `Fragment`, `Author`, `Email`) | **Accept, extended** | Field allow-list: keep RuleID, Description, File, StartLine, EndLine, StartColumn, EndColumn, Commit, Date, Tags, Fingerprint, Entropy, Link. `Secret` is read once to derive the vendor prefix, then discarded. Report read from stdout (V5), never written to disk. (§3 Task 2b, D40) |
| R2-4 | Secret severity needs a source; Gitleaks rules probably have none | V7 | **Accept** | Own map `rules/secret_severity.toml` keyed by Gitleaks rule id, default medium (§3 Task 3, D42) |
| R2-5 | R2 overclaims: the egress scan finds only what the scanner's rules match | Design logic | **Accept** | R2 and the claims now say "values matching the scanner's rules" (§7, §17) |
| R2-6 | `[score.kinds.signal.values]` mixes meanings | v3.1 §10 | **Accept** | Split into `exploitability`, `reachability` and `exposure` tables (§10) |
| R2-7 | Check band calibration across kinds; test that weights sum to 100 | Design logic | **Accept** | Two tests added (§11) |
| R2-8 | Per-plan relocks are costly; relock the set first, per plan only for retries | Design logic | **Accept** | A1 approves plan intent (manifest edits, target version); the set lockfile is built once for A2; per-plan lockfiles only during a FAILED bisect and never shipped (§3 Task 4, D15, D39) |
| R2-9 | Compare integrity with the same hash algorithm | npm lockfiles may hold sha1 or sha512; the registry publishes both `dist.shasum` (sha1) and `dist.integrity` (sha512) | **Accept** | Compare only like with like, using the strongest algorithm both sides have. A sha1-only lockfile entry is an informational finding "weak integrity hash", not a tamper finding. (§3 Task 4, D47) |
| R2-10 | Define what A1 does with manual plans | v3.1 gap | **Accept** | Manual plans are acknowledged only, never approved, and never part of a set (§3 Task 4) |
| R2-11 | Python pinned requirements cannot fix unpinned transitive dependencies | Design logic | **Accept** | Those become manual plans with the reason "transitive dependency not pinned in requirements" (§3 Task 4) |
| R2-12 | The same-database `warn` becomes an assertion | follows from R2-2 and the shared cache | **Modify** | s6 reads the snapshot id that s3 recorded. If it is missing, the rescan is `not_run` (PARTIAL). It never falls back to another snapshot. (§3 Task 5) |
| R2-13 | Naming collision `core/registry.py` vs `packages/npm/registry.py` | v3.1 §5 | **Accept** | `core/registry.py` renamed to `core/plugins.py` (§5) |
| R2-14 | Add `core/http.py`; prefer httpx | Design logic | **Accept** | `core/http.py` on httpx (pinned): host allow-list, no cross-host redirects, size caps, timeouts (§5, D1, D45) |
| R2-15 | List sandbox hardening | Design logic | **Accept** | Non-root user, read-only root with tmpfs, all capabilities dropped, no-new-privileges, no Docker socket, limits, images by digest (§9, D46) |
| R2-16 | `top_n` conflict: use `triage_top_n` and a challenge setting | see R1-1 | **Accept** (merged with R1-1) | §7, §10 |
| R2-17 | Four eval cases per agent is a smoke test; use at least 10 and a hold-out | Design logic | **Accept** | At least 10 labelled cases per agent plus a hold-out set never used to tune prompts (§7) |
| R2-18 | Define `max_turns` and `max_tool_calls` | v3.1 gap | **Accept** | A turn is one model request; tool calls count every tool invocation across turns (§7, §10) |
| R2-19 | An offline database per run folder is too big; use a shared dated cache | Design logic | **Accept** | `.cache/db/<date>/` shared, with its hash in `db_versions.json`; snapshots referenced by an open run are kept (§3 Task 5, §8, D44) |
| R2-20 | Config: `registry.npm` inside `[sources]`; `[plugins]` vs `[plugin.npm]` | v3.1 §10 | **Accept** | `[registries]` table; plugin settings move to `[plugin_settings.<name>]` (§10) |
| R2-21 | Phase 2 is too big; the minimum project must include remediate and validate | Design logic | **Accept** | Phase 2 split into 2a and 2b; the minimum complete project is phases 0 to 5 for npm (§12, D48) |
| R2-22 | Add decision rows for the new fixes | n/a | **Accept** | D37 to D49 (§13) |
| R2-23 | Keep reuse and prompt notes private; label rows Copy, Adapt or Rewrite; check licence and hackathon terms | Old §14 said "write fresh" but its table said "Port" | **Accept** | Moved to `notes/REUSE_AND_PROMPTS.md` (keep out of the public repo) with Copy, Adapt or Rewrite labels and an ownership note; DESIGN.md keeps one sentence (§14, D49) |
| R2-24 | Reword the R2 claim in §17 | see R2-5 | **Accept** | §17 |

## Owner review of the phase 2a vulnerability scan module (27 Nov 2026, design v3.6)

| # | Claim | Verified | Decision | Change |
|---|---|---|---|---|
| R3-1 | deps.dev and npm audit are not independent of OSV and GHSA; a cross-check against them tests matching and parsing, not truth | docs.deps.dev: "the security advisories from OSV"; GitHub Advisory Database docs list NVD, npm security advisories, PyPA, Go vulncheck and RustSec as sources; npm audit's docs did not load, so its source is unconfirmed | **Accept** | No deps.dev cross-check; section 11 names scanner agreement as a matching and parsing check |
| R3-2 | Taking the highest CVSS across tools biases upward and mixes versions; store every score with version, vector and tool, and choose by a documented rule | debug GHSA-gxpj-cx7g-858c: GHSA 3.7 (CVSS 3.1), NVD 5.3 (CVSS 3.0); urllib3 GHSA-gm62-xv2j-4w53 has only a CVSS 4.0 score (8.9) | **Accept** | `Score` {tool, source, version, vector, score} on every finding; publisher-first choice rule (Task 3, D57) |
| R3-3 | Expected answers built from osv.dev are circular for OSV-Scanner | `tests/expected/*.toml` cite OSV API queries | **Accept** | 8 advisories read from their GHSA pages into `tests/expected/ghsa-checked.toml` before tool output for them was read (one, debug GHSA-gxpj, after); `test_finding_matches_the_publisher_page` (section 11) |
| R3-4 | A no-CVSS, no-CVE advisory: severity from the label (heuristic), exploitability unknown, never 0; unknown must lower the confidence shown | goof: 11 such findings, all GHSA-only, labels agree in both tools | **Accept** | Task 3 text; tests come with s4 (prioritise vuln) |
| R3-5 | A version chosen by the scanner is possible, never confirmed | B-009 (flask `>=2.0`) | **Accept** | s3 labels it `version_source = "scanner"` (tested); the s4 test that it never scores as confirmed comes with s4 |
| R3-6 | `--no-resolve --no-call-analysis all` change results and must be written down | B-020, B-021 | **Accept** | Design rule 9, section 9, D58 |

