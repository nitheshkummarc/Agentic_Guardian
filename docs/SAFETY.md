# Tool behaviour and safety facts

Confirmed behaviour of the pinned tools and external services, with the version and date each fact was checked. DESIGN.md section 17 lists what phase 0 must answer; each answer is here. Recorded behaviour wins over documentation; a difference is logged in `docs/BUGS.md`.

Real tool output behind these facts: `tests/fixtures/tool-output/<tool>-<version>/` (secrets turned back into placeholders, local paths scrubbed) and `tests/fixtures/tool-output/probe.json`, made by `scripts/probe_tools.py` on the fixtures from `tests/fixtures/build.py`.

Pinned versions: syft 1.57.2, grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 (`tools/tools.lock`). Probe run: 2026-11-27, Windows 11.

## Section 17 answers

| Item | Answer | Checked |
|---|---|---|
| Gitleaks config precedence; `.gitleaksignore` loading; `--ignore-gitleaks-allow`; stdout report | Confirmed on `hostile-config`. Without `--config`, the repo's `.gitleaks.toml` (allow-list everything) is used: 0 findings (V1). In git mode on a full checkout, the source-root `.gitleaksignore` hides the GitHub token by its `<commit>:<file>:<rule>:<line>` fingerprint (V3). Without `--ignore-gitleaks-allow`, the `gitleaks:allow` line hides the AWS key (V4). `-r - -f json` writes the report to stdout and prints `[]` when nothing is found (V5). Our way finds all 3 planted secrets. | gitleaks 8.30.1, 2026-11-27 |
| `gitleaks git` on a no-checkout clone | Works: `git clone --no-checkout --shared` leaves 0 working-tree files and `gitleaks git` scans every commit (6 of 6 file secrets in `planted-secrets`, including the history-only `deploy/id_rsa`; 3 of 3 in `hostile-config`). **Commit messages are not scanned**: the secret planted in a commit message is not reported (detection gap; `Message` is dropped by the allow-list either way). In `dir` mode, fingerprints use the scan path as given (absolute), so a repo's relative `.gitleaksignore` entry does not match there. | gitleaks 8.30.1, 2026-11-27 |
| Gitleaks JSON fields (`Line` excluded) | Fields seen: Author, Commit, Date, Description, Email, EndColumn, EndLine, Entropy, File, Fingerprint, Match, Message, RuleID, Secret, StartColumn, StartLine, SymlinkFile, Tags. `Line` is absent (V6). `Link` and `Fragment` did not appear (omitempty). Rule ids for the planted fakes: `aws-access-token`, `github-pat`, `slack-bot-token`, `private-key`, `npm-access-token`. | gitleaks 8.30.1, 2026-11-27 |
| OSV-Scanner `osv-scanner.toml` and `--config` override | Confirmed. With our empty `--config`, `hostile-config` reports lodash (`GHSA-jf85-cpcp-j695` among others) and requests. Without it, the repo's `osv-scanner.toml` hides both packages (exit 0, no advisories) (V9). **New:** directory mode skips `.gitignore`-matched files unless `--no-ignore` (B-007); with the repo's `.gitignore` honoured, `hostile-config` gives exit 128 "No package sources found". | osv-scanner 2.7.1, 2026-11-27 |
| OSV-Scanner offline flags and database sizes | `scan source -r --no-ignore --offline-vulnerabilities --download-offline-databases` downloads one `all.zip` per ecosystem found into `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` (`.cache/db/<date>/osv/osv-scalibr/<Ecosystem>/`): npm 212 MB, PyPI 37 MB, Go 13 MB, Maven 10 MB (284.6 MB total, 2026-11-27). Later runs with `--offline-vulnerabilities` read only that folder. Exit codes: 0 no advisories, 1 advisories found, 128 no package source. No source for a PEP 621 `pyproject.toml`, a Zig project or a secrets-only repo. For `flask>=2.0` it reports version `2.0`, the range lower bound (B-009). Paths in its messages are printed relative to the drive root (B-012). | osv-scanner 2.7.1, 2026-11-27 |
| OSV-Scanner network use and code execution beyond `--offline-vulnerabilities` | `--offline-vulnerabilities` makes only vulnerability matching local. **Transitive resolution stays on**: for `requirements.txt` and `pom.xml` it queries deps.dev (the `--data-source` default) and registries, and reports packages the repo does not list (hostile-config: `certifi@2026.7.22`, the newest release at scan time, `idna`, `urllib3`; maven-app: `log4j-api@2.14.1`; it warned "enricher transitivedependency/pomxml may be risky when run on untrusted artifacts") (B-020). **Go call analysis is on by default** and was skipped only because Go is not installed (B-021). Every run now passes `--no-resolve --no-call-analysis all` (`core/scanners.py` `OSV_LOCAL_ONLY`); OSV fixture output was re-recorded with them (only hostile-config and maven-app changed). | osv-scanner 2.7.1, 2026-11-27 |
| OSV-Scanner offline database missing or out of date | With `--offline-vulnerabilities` and no zip for an ecosystem the target uses: exit 127, stderr "could not load db for <ecosystem> ecosystem: unable to fetch OSV database: no offline version of the OSV database is available", stdout an empty `results` list. With `--download-offline-databases`, an existing zip that differs from the remote is **replaced** (checked by altering a staged copy of the Go zip: it came back with the remote's bytes), so the flag is never used on a snapshot folder; `core/dbcache.py` `fill_osv` downloads into a staging folder and moves in only ecosystems the snapshot lacks. | osv-scanner 2.7.1, 2026-11-27 |
| Version spelling across scanners | OSV-Scanner writes Go module versions without the `v` (`pkg:golang/golang.org/x/text@0.3.0`); Syft and Grype keep it (`@v0.3.0`). OSV-Scanner adds `?source=PUBLIC_REGISTRY` to npm purls; Grype's purls carry no qualifiers. s3 joins on `identity.match_key()` (B-019). | osv-scanner 2.7.1, syft 1.57.2, grype 0.122.1, 2026-11-27 |
| Grype database identity | `grype/6/import.json` holds `digest` (xxh64), the source URL with `checksum=sha256:...` and `client_version`; Grype's JSON report repeats that source URL in `descriptor.db.status.from`. s3 records these and the sha256 of `import.json` in `raw/db_versions.json`; the 3.6 GB `vulnerability.db` is not hashed, its size is recorded. | grype 0.122.1, 2026-11-27 |
| Syft and Grype config lookup and `-c`; empty working dir and HOME suppress repo configs | Confirmed for both. Every run used `-c config/tools/<tool>.yaml` from an empty working dir with HOME and XDG pointed at it: `hostile-config` still gives lodash and requests (Syft) and `GHSA-jf85-cpcp-j695` (Grype). Passing the repo's own `.grype.yaml` instead hides that advisory, so the threat is real. Defaults under `~` (Syft cache, Grype DB) would land in the throwaway HOME, so the wrapper sets `SYFT_CACHE_DIR` and `GRYPE_DB_CACHE_DIR` into `.cache/`. | syft 1.57.2, grype 0.122.1, 2026-11-27 |
| Grype database pinning with a fixed cache dir and auto-update off | `grype db update` with `GRYPE_DB_CACHE_DIR=.cache/db/2026-11-27/grype` wrote schema v6.1.10, built 2026-11-26T06:22:34Z, `valid: true`, 3.65 GB on disk (`6/vulnerability.db`). Scans then ran with `db.auto-update: false` and `validate-age: false` from our config and used that file. Size is large; one shared dated copy (D44), never one per run. | grype 0.122.1, 2026-11-27 |
| Syft behaviours listed in Task 1, Maven depth | On all 9 fixtures: one run writes native JSON and CycloneDX. Unpinned `flask>=2.0` dropped (python-app). `go.mod` only: component, no edges. CycloneDX holds `file` components without purl (filter by type). File locations only in native JSON, as `/path` relative to the scanned root. npm dev dependencies are included with `javascript.include-dev-dependencies: true` but carry no dev flag, and the project root gets no edge to them; root edges come from `package.json` `dependencies` only. Syft adds the project itself as a component (npm and Maven) with edges to its direct dependencies. **PEP 621 `pyproject.toml` `[project] dependencies` are not read** (0 components). Maven: `pom.xml` gives the project and its direct dependency with one edge, no transitive depth. GitHub Actions in workflows become `pkg:github/...` components. | syft 1.57.2, 2026-11-27 |
| `npm ci` lockfile mismatch error | not run: needs the sandbox image and Docker (phase 5). Documented behaviour in REVIEW_DECISIONS V11 | open, phase 5 |
| Hostile `.npmrc` ignored once moved aside | not run: npm runs only in the sandbox (Docker, phase 5); `steps/test_relock_isolation` proves it then | open, phase 5 |
| npm registry `dist.integrity` / `dist.shasum`; PyPI JSON API hashes | see "Registry hashes" below | registry.npmjs.org, pypi.org, 2026-11-27 |
| VulnBump cases: which are public, licence | see "VulnBump" below | snyk.io, github.com, 2026-11-27 |
| Model provider terms for code in prompts (Groq, Gemini, DeepSeek) | see "Model providers" below | provider pages, 2026-11-27 |
| Structured JSON output per provider and pinned model | not run: needs API keys (owner decision 2026-11-27, live evals skipped). The harness asks for plain JSON text and validates it with the same schema gate for every provider (R6), so no provider JSON mode is relied on | open, live evals |
| Gitleaks stdin mode for the agent egress scan (R2) | `gitleaks stdin --config ours -r - -f json` reports each hit with `Secret`, `RuleID`, line and columns and `File` empty; one fake AWS key and one fake GitHub token found in 91 bytes in about 0.4 s. A `gitleaks:allow` comment on the line hides a generic API key unless `--ignore-gitleaks-allow` is passed (checked both ways); the egress scan always passes it. `Secret` is read in memory to mask the text and never stored | gitleaks 8.30.1, 2026-12-06 |

## Registry hashes

- **npm** (`https://registry.npmjs.org/<name>/<version>`): `dist` holds `integrity`, `shasum`, `signatures` and `tarball`. `integrity` is `sha512-...` (SRI, base64); `shasum` is a 40-hex SHA-1. Old releases checked (`ms` 0.1.0, `left-pad` 0.0.3, `debug` 0.1.0) also carry a `sha512` integrity, so a lockfile entry with only `sha1-...` integrity can still be compared at sha1 strength only (D47: "weak integrity hash").
- **PyPI** (`https://pypi.org/pypi/<name>/<version>/json`): each file in `urls` has `digests` with `sha256`, `md5` and `blake2b_256` (checked on `requests` 2.19.1: one wheel, one sdist). `sha256` is the comparison hash.

## Gitleaks wrapper (checked 2026-11-27, Gitleaks 8.30.1, planted-secrets and hostile-config)

- `gitleaks git <no-checkout clone> --config ours --ignore-gitleaks-allow -i <empty dir> -r - -f json --exit-code 0` finds all 6 planted file secrets, including the history-only key; stderr carries no secret value (checked against every planted value).
- `--log-opts=--max-count=N` scans only the newest N commits: secrets added earlier and still at HEAD are not reported (B-031). A capped scan therefore also runs dir mode on a HEAD tree.
- `--max-decode-depth` defaults to 5 (decoding on).
- Dir mode prints `File` and `Fingerprint` with the absolute scan path in forward slashes on Windows (`D:/.../app/config.py:github-pat:3`). A `.gitleaksignore` at the scanned root holding that absolute fingerprint hides the finding; a relative entry does not. The HEAD tree is a sparse checkout without `/.gitleaksignore`, so neither form can apply.
- Commit messages are not scanned (unchanged from phase 0).

## Syft dependency edges (checked 2026-11-27, Syft 1.57.2, goof)

- The npm lock cataloger records no edge from the root package to its devDependencies (`snyk`, `nodemon`, `browserify` in goof), and no parent for some optional packages (`uglify-js`, `kerberos`). These packages are roots of the s2 graph, so report paths for their findings start at them (B-028).

## Intel feeds (KEV, EPSS)

Checked 2026-11-27 through `core/http.py` (no redirects, both hosts on the allow-list); responses recorded in `tests/fixtures/intel/`.

- **CISA KEV** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`): one JSON file, 1,898,186 bytes, keys `title`, `catalogVersion` (`2026.11.25`), `dateReleased`, `count` (1805) and `vulnerabilities` (1805 entries with `cveID`, `dateAdded`, `dueDate`, `knownRansomwareCampaignUse`, ...). The CSV feed on the same host has the same 1805 rows. The catalog search page on cisa.gov ignores its `search_api_fulltext` filter, so it is not a usable check.
- **FIRST EPSS** (`https://api.first.org/data/v1/epss?cve=<id>,<id>,...`): `status` "OK", `total`, `offset`, `limit` 100 and `data` rows `{cve, epss, percentile, date}` with values as strings ("0.999990000"). A CVE with no score is left out of `data` (CVE-2099-0001; CVE-2022-24304 in goof), so absence means "no score", not 0. No model version field. Scores dated 2026-11-26 on 2026-11-27.
- **Grype 0.122.1** carries KEV (`knownExploited`) and EPSS (`epss`, dated 2026-11-25 in the 2026-11-27 snapshot) in its own database; s4 uses the feeds above, and Grype's copy is the second path in the tests.

## VulnBump

- The harness and all 43 evaluation cases are public at `https://github.com/snyk-labs/snyk-vulnbump` (blog: "The VulnBump harness and all 43 evaluation cases are open-sourced"), licence Apache-2.0 (`LICENSE`, "Copyright 2026 Snyk Ltd."; a `NOTICE` file exists). Cases: `benchmarking/cases/cases.yaml`.
- The 43 cases are third-party repositories cloned at run time under their own licences; they are not in the VulnBump repo. Using one as a fixture needs that repository's own licence checked.
- Tasks are derived at run time from a Snyk scan (needs the Snyk CLI and a token), and the vulnerability database is not pinned, so results drift. DESIGN.md section 15 already says our numbers are not comparable to Snyk's.
- Decision for this project: own fixtures stay the default (DESIGN.md section 7, "Fixture sources"); VulnBump cases may be used only after checking each case repository's licence.

## Model providers

Checked 2026-11-27 for prompts that contain source code from the analysed repo. Pages read are listed; pages that could not be read are named.

| Provider | Trains on API inputs | Retention | Free vs paid | Source |
|---|---|---|---|---|
| Groq | Not stated on the pages read; API data is governed by the Groq Services Agreement and DPA (not read) | "By default, Groq does not retain customer data for inference requests"; logs for reliability or abuse up to 30 days; Zero Data Retention available to all customers in Data Controls | not distinguished | https://console.groq.com/docs/your-data (no date), https://groq.com/privacy-policy/ (effective 12 Nov 2025) |
| Google Gemini API | **Unpaid services: yes**, "to provide, improve, and develop" Google products, and "human reviewers may read, annotate, and process your API input and output". Paid services: "Google doesn't use your prompts ... or responses to improve our products" | Paid: prompts and responses logged "for a limited period of time" for abuse detection (no number of days) | Paid only through a Cloud project with active billing | https://aistudio.google.com/docs/terms (redirect from ai.google.dev/gemini-api/terms), effective 23 Mar 2026 |
| DeepSeek | Yes under the privacy policy ("to train and improve our technology"), with an opt-out right by request | "as long as you have an account"; stored in the People's Republic of China | not distinguished | https://cdn.deepseek.com/policies/en-US/deepseek-privacy-policy.html (last update 10 Feb 2026); the API terms page returned HTTP 403 |

Consequences, before the first live agent call (phase 4):
- The free tier of the Gemini API must not receive analysed code: it trains on inputs and allows human review. Gemini is usable only with a billed Cloud project.
- Groq (the default provider, D51): turn on Zero Data Retention in Data Controls before live runs, and read the Services Agreement and DPA for the training answer.
- DeepSeek stays optional and off by default: it trains on inputs unless opted out and stores data in China.
- These points go to the owner before live runs (CLAUDE.md, owner to-do).

## npm registry and lockfile facts (checked 2026-12-06, registry.npmjs.org)

- Version documents (`/<name>/<version>`, scoped as `@scope%2Fname`) carry `dist.integrity` (sha512 SRI), `dist.shasum` (sha1 hex) and `dist.tarball`; they also carry maintainer names and e-mails, which the recorded copies in `tests/fixtures/registry/npm/` drop.
- goof (`package-lock.json` v2): 1,274 entries, 416 with sha1-only integrity, 326 bundled under `nyc` with no integrity of their own, 4 with `hasInstallScript` (core-js, fsevents, kerberos, nodemon), no workspace links, every `resolved` on registry.npmjs.org.
- `lodahs` (one swap from lodash) is a real removed malicious package: OSV lists GHSA-hm6q-r2jc-cpqh (CVE-2019-19771) and MAL-2025-25502; Grype 0.122.1 on the 2026-11-27 database reports only the GHSA. The npm-app fixture only names it, resolved on an `.invalid` host.
- `npm-high-impact` 1.13.0 (`lib/top.js`, 17,338 names) is the typosquat list (D62); its tarball sha512 matched the registry's `dist.integrity`.
- Scanner database downloads run in the scanner binaries, not through `core/http.py`; `tests/conftest.py` refuses them at `proc.run()` along with all httpx traffic, and pins tests to the 2026-11-27 snapshot (a test run on 2026-12-06 downloaded a Grype database before this guard, B-036).
- Syft 1.57.2 joins an npm dependency by name to every installed version of it (goof: 721 package/name pairs with several versions, 1,580 edges the lockfile does not support); for packages a plugin parsed from a lockfile, s2 uses the plugin's edges instead (B-037).
