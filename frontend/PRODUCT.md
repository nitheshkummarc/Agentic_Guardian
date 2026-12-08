# Supply Guardian UI: product

## What it is

The local web interface of Supply Guardian, a tool that analyses a repository's software supply chain: it inventories the dependencies, finds vulnerabilities, leaked secrets and risky patterns, scores them, asks AI agents for a second opinion, proposes fix plans, and validates an approved fix in a sandbox. The UI reads one local API (`/api`, served by `guardian ui` on 127.0.0.1) and never computes a score, plan or verdict itself.

## Who uses it, and where

A developer or security engineer at their own machine, reviewing one repository at a time: in an office or at home, day or evening, often next to an editor and a terminal. Runs take minutes; reviews of findings and plans take longer and are interrupted. Light and dark both follow the system setting.

## The job

1. Start a run on a repository, knowing beforehand what will be fetched and what will be sent anywhere.
2. Watch each step finish and read its results as they land, without waiting for the final report.
3. Understand which findings matter: score, band, every factor with its grade and basis, the dependency path, the evidence behind it, and the AI opinion kept apart from the facts.
4. Take the next step: approve fix plans (Gate A1), build and approve the change set (Gate A2), validate it in the sandbox, then Gate B and the draft PR.
5. Open or download the report.

## Platform

`web`: a single-page app built with Vite, React and TypeScript, served as static files by the FastAPI app. Desktop first, works at 360px wide.

## Brand commitments (owner)

- It looks and feels like a crafted product, not a generated template. A real colour palette with tinted surfaces, never a stark white page.
- No purple, violet or indigo. No pill-shaped text buttons. No em dashes. No AI-sounding copy, no "made with AI" tags.
- Severity is always text plus colour (Critical, High, Medium, Low).
- Every number on screen comes from a stored run. Unknown stays unknown.
- One primary action per screen. Every approval needs a name and is a deliberate act; its button stays disabled until the precondition holds.
- AI output is labelled "AI opinion", kept apart from evidence, with dropped-claim and masked counts.

## Content truth

- Step names: s1 intake, s2 inventory, s3 risks, s4 prioritise, plans, s5 investigate, Gate A1, Gate A2, s6 sandbox, Gate B, s7 pull request (off by default), s8 report.
- Statuses: ok, not_run, inconclusive, failed; run states: queued, running, finished, failed, interrupted, incomplete.
- Verdicts: VERIFIED, PARTIAL, FAILED, shown only from the stored verdict.
