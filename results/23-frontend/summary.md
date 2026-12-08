# Result 23: frontend

- **Module:** frontend (phase 7): the top-level `frontend/` app (Vite 8.4.1, React 19.3.1, react-router 8.5.3, TypeScript 7.0.2, Vitest 5.1.2; exact versions in `package-lock.json`), own tokens in plain CSS modules, `PRODUCT.md` and `DESIGN.md`; served by `guardian ui` from `frontend/dist/` (D77)
- **Date:** 2026-12-08
- **Runs shown:** `20261207T121143Z-1232` (goof through `guardian run`, result 21) and `20261208T073430Z-0f65` (goof started from `POST /api/runs`, result 22); agents off in both, so no AI opinion exists to show on goof
- **Browser:** Microsoft Edge headless (installed on the machine; Playwright not added), Windows 11
- **Docker:** not installed; s6 is `not_run`, so Gate A2 cannot approve an npm set (lockfile not prepared) and Gate B never opens

## Pages and what they show (from stored run files only)

| Page | Route | Shows | Screenshot |
|---|---|---|---|
| Runs | `/` | every run, state, headline counts | `screens/01-home.png` (cut to the two goof runs: older runs name local fixture folders) |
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

## Not done in this module (owner)

- Starting a run from the New run form, keyboard-only navigation and passing A1 and A2 by clicking need a browser driven by a person or by Playwright, which needs the owner's approval as a new dependency. The same requests the pages send were made with `curl` (result 22) and are covered by `tests/api` and `tests/steps/test_gates.py`.
- A2 approval on goof is refused by design until Docker can prepare the npm lockfile.
