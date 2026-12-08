# Supply Guardian UI: design

The visual and interaction contract for `frontend/`. Product truth is in `PRODUCT.md`; the system design is `../docs/DESIGN.md` (D77). Tokens live in `src/styles/tokens.css`; this file says why they are what they are and how they are used.

Direction seed: none (the impeccable seed engine is a downloaded binary and was not run). Mode: operate, code-led.

## Direction: a line diagram, not a dashboard

A run is a journey through fixed stops, so the run page is drawn as a transit line:

- **Stations** are the steps (s1, s2, s3, s4, plans, s5, s6, s8): round nodes on one track, filled as each step finishes.
- **Signals** are the gates (A1, A2, B): square lamps. A lamp is dark while blocked, amber while it waits for a person, green once cleared. The track past a gate stays grey until the gate clears.
- **s7** is drawn dashed and labelled "off" while draft PRs are off.
- Every station is a link to its page, with a one-line digest under it (`324 vulns`, `0 of 96 approved`). The line scrolls sideways on narrow screens; nothing on it is decoration.
- On step pages the header is compact: one title row and station names only (the digest stays in each station's label and tooltip), so the page's own content starts high. On narrow screens the line scrolls to the current station.

Below the line, the run page shows the **one next action** (A1, then build the set, then A2, then the sandbox, then Gate B, then the report), the **step results ledger** (one row per finished step, summary from the stored step file) and the **activity log** (server-sent events as they arrive).

## Colour

| Role | Light | Dark | Use |
|---|---|---|---|
| Rail | `#0f2b27` spruce | same family, deeper | Navigation rail and the next-action band |
| Ground | `#e6ece8` mineral | `#0b1513` | Page background, never plain white |
| Sheet | `#f6f8f5` | `#121f1d` | Content surfaces |
| Accent | `#0b6b66` lagoon teal | lighter teal | Primary action, links, track |
| Go, wait, stop, idle | green, amber, red, grey | lifted for contrast | Step and gate state, always with a word and an icon |
| Severity | critical red, high orange, medium ochre, low steel blue, info grey | lifted | Always with the word (Critical, High, Medium, Low, Info) |
| AI | steel-blue tint with its own border | same in dark | AI opinion panels only |

No purple, violet or indigo anywhere, including hover and focus states. Colour never carries meaning alone: every state and severity has its word next to it.

## Type

- System UI font for prose and controls; `--font-data` (system monospace) only for data: purls, versions, hashes, ids, paths, diffs.
- Scale `--text-xs` 12px to `--text-3xl` 30px. Body 15px. Headings tighten letter-spacing slightly; numbers use tabular figures.

## Space, shape, depth

- 4px spacing base (`--s-1` to `--s-12`).
- Radius: controls 6px, sheets 10px, chips 4px. Buttons are rectangles with small radii, never pills.
- Two shadows: `--shadow-1` for sheets, `--shadow-2` for the next-action band. Borders do most of the separation.

## Components

| Component | Rule |
|---|---|
| Button | Primary (one per screen), secondary, quiet, danger. Disabled while its precondition is unmet, with the reason in text next to it. `:active` scales to 0.97. |
| StatusMark | Icon plus word for every status; the tone comes from the status, the word may be overridden. |
| SeverityBadge | Square swatch plus word. |
| Sheet | Titled section with optional actions; `flush` for tables. |
| Hash | First 12 or 16 characters with a copy button; the full value in the title. |
| Evidence | Ids as disclosure buttons; opening one loads the record and links its raw tool output. |
| AI opinion | Own tint and label "AI opinion · agent", verdict tag, claims with their evidence, model, fallback, dropped-claim and masked counts. Disputes show each view side by side. |
| Diff | One line per row, sign kept as text, add, delete and hunk lines tinted. |
| Figures | Counts as a row of large numbers with labels, never cards. |
| Step heading | Step title, its status word and duration on one line; the intro and the step's notes under it. |
| Finding header | The advisory title first (as GitHub's advisory pages do), then one line of facts: package and version, advisory id, advisory severity with CVSS, KEV. The priority score sits apart in its own box labelled "Priority", so the band is never read as the advisory severity. |
| BandBar | Stacked bar plus a badge and count per level; used for priority bands and for advisory severity (unknown drawn as its own level). |

## Motion

From `emil-design-eng`: ease-out `cubic-bezier(0.23, 1, 0.32, 1)`; presses 140ms, state changes 200ms; new ledger rows land with a 4px rise over 360ms; the running station pulses; band bars grow to their share. Nothing moves for decoration. `prefers-reduced-motion: reduce` removes every animation and transition.

## Accessibility

- Real `button`, `a`, `label` and `details` elements; a skip link; visible focus ring (`--focus`) on every control, in the rail ink on the dark next-action band.
- After a decision removes a plan from the list, focus moves to the plan now in its place.
- Targets at least 44px (`--target`). Works at 360px: the rail becomes a top bar, tables scroll inside their sheet, the line scrolls sideways.
- Light and dark follow the system setting.
- `scripts/ui_check.py` checks overflow, focus rings and target sizes on every page of a stored run (D78).
- Text alternatives: the band bar and factor bars have labels with their numbers; the dependency path is an ordered list.

## Copy

Plain, specific sentences that say what happened and what to do next. No em dashes, no exclamation marks, no "AI-powered", no filler. Unknown values say "unknown", "none" or "not run", never a guess.
