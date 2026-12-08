# Result 23: frontend

- **Module:** frontend (phase 7): the top-level `frontend/` app (Vite 8.4.1, React 19.3.1, react-router 8.5.3, TypeScript 7.0.2, Vitest 5.1.2; exact versions in `package-lock.json`), own tokens in plain CSS modules, `PRODUCT.md` and `DESIGN.md`; served by `guardian ui` from `frontend/dist/` (D77)
- **Date:** 2026-12-08
- **Runs shown:** `20261207T121143Z-1232` (goof through `guardian run`, result 21), `20261208T073430Z-0f65` (goof started from `POST /api/runs`, result 22), `20261208T082011Z-329e` (goof started from the New run form in the browser), and `20261208T150000Z-c1c1`, `20261208T151500Z-c1c2`, `20261208T153000Z-c1c3` (copies of `...-0f65` for the gate click-through); agents off in all, so no AI opinion exists to show on goof
- **Browser:** Microsoft Edge driven by Playwright 1.65.3 (D78; first pass with Edge headless from the command line), Windows 11
- **Docker:** not installed; s6 is `not_run`, so Gate A2 cannot approve an npm set (lockfile not prepared) and Gate B never opens

## Pages and what they show (from stored run files only)

| Page | Route | Shows | Screenshot |
|---|---|---|---|
| Runs | `/` | every run, state, headline counts | `screens/01-home.png` (cut to the two newest rows, the click-through copies of `...-0f65`, whose start time comes from the id given to the copy; older rows name local fixture folders) |
| New run | `/new` | target, ref, name, consent box; what will be fetched and sent, from `/api/preflight`, before anything is | `screens/11-new-run.png` |
| Run overview | `/runs/<id>` | the line (8 steps, 3 gates, s7 off), the one next action, step results with durations, activity from the event stream | `screens/02-overview.png`, `13-overview-light.png`, `18-api-run-finished.png`, `14-mobile-overview.png` |
| s1 Intake | `.../intake` | source, consent, commit, manifests routed per plugin, conflicts, plugin errors | `screens/16-intake.png` |
| s2 Inventory | `.../inventory` | counts, dependency tree from each direct dependency with worst severity, component search, coverage gaps | `screens/03-inventory.png` |
| s3 Risks | `.../risks` | vulnerabilities (filter by severity and text), secrets as prefix only, signals with their s4 band, scanner runs, database snapshot | `screens/04-risks.png`, `21-mobile-risks-dark.png` |
| s4 Prioritise | `.../prioritise` | band bar with words, KEV and EPSS data, ranked findings with the factors that weigh most and confidence | `screens/05-prioritise.png`, `19-api-run-light.png` |
| Plans and Gate A1 | `.../plans` | each plan with edits, targets, `plan_hash`, conflicts, Upgrade Reviewer opinion; approve, defer, reject or acknowledge with a name, disabled until the run finished and a name is given | `screens/06-plans.png`, `15-mobile-plans-light.png` |
| s5 Investigate | `.../investigate` | opinions, disputes side by side, inspections, upgrade reviews, calls and tokens | `screens/17-investigate.png` |
| Change set and Gate A2 | `.../change-set` | build the set, combined diff with lockfile, `set_hash`, relock status; approve disabled unless prepared and every plan still approved | `screens/08-change-set.png` |
| s6 Sandbox and Gate B | `.../sandbox` | stored verdict with fixed, still present, new and unconfirmed, checks with logs, or the not_run reason and the `guardian step s6` command; Gate B only for VERIFIED | `screens/09-sandbox.png` |
| s8 Report | `.../report` | report.html in a sandboxed frame, open in a tab, download report.json | `screens/10-report.png` |
| Finding | `.../findings/<id>` | dependency path from `/api/.../paths`, every factor with grade, basis and evidence ids, details, AI opinion or "no agent looked", the plans that fix it and their A1 state | `screens/07-finding.png`, `20-mobile-finding-light.png` |
| Settings | `/settings` | providers with key present or not (never a value), models per role, limits, tokens used today, Docker, draft PRs | `screens/12-settings.png` |

## Numbers checked against the run files

| Screen | Number on screen | Source |
|---|---|---|
| Overview, line | 2 manifests, 987 components, 324 vulns, 37 high, 96 plans, 0 AI calls, 2 files | `steps/*.json` counts through `sequence.describe` |
| Inventory | 987 components, 35 direct, 415 dev only, 1,649 edges, 141 with vulnerabilities, 0 gaps | `s2.json` components and edges, `s3.json` distinct vulnerable purls (equals s3 `counts.components` 141) |
| Risks | 324 vulnerabilities, 0 secrets, 8 signals, 231 advisories; grype 0.122.1, osv-scanner 2.7.1, gitleaks 8.30.1 | `s3.json` |
| Prioritise | 0 critical, 37 high, 282 medium, 13 low, 0 info of 332; top V0146 jquery 80.7 KEV | `s4.json` |
| Plans | 96 actionable, 0 approved, 39 major, 6 manual, 0 conflicting pairs | `/api/runs/<id>/gates` over `plans.json` |
| Finding V0146 | path goof@1.0.1 to jquery@2.2.4; factors 20.7 of 30, 25 of 25, 10 of 20, 15 of 15, 10 of 10 | `/paths`, `s4.json` factors (weight times value) |

## Checks

| Check | Result |
|---|---|
| `npm run typecheck` (tsc, strict, `noUncheckedIndexedAccess`) | no errors |
| `npm test` (Vitest: `lib/flow.test.ts`, `lib/format.test.ts`) | 12 passed |
| `npm run build` | 126 modules, CSS 26.7 kB, JS 347.6 kB (105.8 kB gzip) |
| Desktop 1440px, dark | every page above |
| Light | overview, plans at 360px, prioritise, finding at 360px |
| 360 CSS pixels | overview, plans, finding, risks: no page overflow; wide tables and the line scroll inside their own box (B-080) |
| Live run | `POST /api/runs` from the API; the overview of that run lists every event with its time and each step's duration (`18-api-run-finished.png`) |
| Bugs found in the browser | B-079 (older runs without counts), B-080 (360px overflow, top bar height), B-082 (not_run drawn as a warning); in review B-083, B-085 |

Headless Edge limits met while taking these (not app faults): a window is at least about 500px wide, so 360px shots use a 504px window at device scale 1.4; a page with an open event stream never settles under the virtual clock, so a mid-run screenshot hangs or, with a plain timeout, is taken after the browser stops the page's requests; sandboxed frames are not painted unless site isolation is off for the shot (`10-report.png`).

## Second pass: design review and browser checks (2026-12-08, owner request)

The owner asked for the app to be checked against good real products and driven in a browser. Reference pages read for layout (screenshots kept out of the repo): the GitHub advisory page and OSV entry for GHSA-jpcq-cgw6-v4j6, and deps.dev for lodash 4.17.4; socket.dev answered with a bot check and was left alone. What they do that the app did not: the advisory title leads, facts sit on one line under it, the score is apart and labelled, and the page content starts near the top.

Changes from that review:

| Before | After |
|---|---|
| The full run header (target, meta, line with digests) on every step page, about 270px | compact header on step pages, about 120px: title row and station names; the full header stays on the overview |
| Finding page led by `jquery@2.2.4` with the advisory in small grey text; band "High" and severity "Medium" side by side without labels | advisory title as the heading, one fact line (package, advisory, "Advisory severity Medium CVSS 6.9", KEV), score box labelled "Priority" |
| Step status floated at the far right; notes in their own card above the counts | status and duration beside the step title; notes as a list under the intro |
| Risks counts card with empty space under it | vulnerabilities by advisory severity as a band bar (critical, high, medium, low, unknown), counted from `s3.json` |

Click-through on copies of `...-0f65` (`.cache/ui_click.py`, local: it records approvals, which no committed helper may do):

| Step | Result |
|---|---|
| A1 before a name | Approve disabled, "Enter your name above to decide." shown |
| A1 decisions | Approve P0001, P0002; Defer P0003; Reject P0004; Acknowledge P0006 (manual); each stored by `routes_approval.py` with name "Test reviewer" and the plan's `plan_hash` (5 of 5 equal) |
| A2 | "Build the change set" made A0001 from P0001 and P0002, `set_hash` e420baeac38e5f94 (same on every copy); status `lockfile_not_prepared`; Approve at Gate A2 disabled with "This set cannot be approved: lockfile not prepared. ... Docker must be running when the set is built." |
| Keyboard only | name field after 21 Tab presses (skip link first), Approve after 11 more, Enter stored `approve` for P0041; focus then on the next plan's summary (B-089) |
| Console and page errors | none |

New run from the browser: the form filled by Playwright (Start disabled until consent), Start posted the run, the page moved to `/runs/20261208T082011Z-329e` and showed each step as it finished (`27-run-live.png`: s1 and s2 done, s3 running). Finished in about a minute (database snapshot 2026-12-08 already cached). Against `...-0f65`: 987 components, 324 vulnerabilities (same ids, packages and advisories), 332 scores and bands, 102 plan hashes, all equal. Consent name in `audit.jsonl`.

`scripts/ui_check.py --run 20261208T082011Z-329e`: 11 pages at 360 and 1440px, light and dark, 40 Tab stops: 0 problems. Before the fixes it reported 92 tree rows under 44px (B-088); with B-087's rule put back it reports "no focus ring on 'Review plans'".

New screenshots: `22-a1-no-name.png`, `23-a1-decided.png`, `24-a2-set.png`, `25-keyboard-focus.png`, `26-new-run-filled.png`, `27-run-live.png`, `28-run-finished.png`; `01` to `21` retaken with Playwright on the new layout (no page-wide sideways scroll on any).

Bugs: B-087 (focus ring on the next-action link), B-088 (targets under 44px), B-089 (focus lost after a decision), B-090 (relock note "."), B-091 (line clipped at 1440px, current station off screen at 360px, activity text overflow).

## Not done in this module (owner)

- A2 approval on goof is refused by design until Docker can prepare the npm lockfile.
