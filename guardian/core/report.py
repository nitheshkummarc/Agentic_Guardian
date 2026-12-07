"""Build report.json from a run's step files and render the self-contained report.html from it."""

import json
from collections import deque
from html import escape
from typing import TypeVar
from urllib.parse import unquote

from pydantic import BaseModel

from guardian.core import audit, evidence, workspace
from guardian.core.models import (
    AgentResult,
    Edge,
    EvidenceRef,
    Finding,
    Inspection,
    Opinion,
    Priority,
    Report,
    RunMeta,
    S1Result,
    S2Result,
    S3Result,
    S4Result,
    S5Result,
    S6Result,
    Score,
    SecretFinding,
    Signal,
    SignalFinding,
    StepLine,
)

M = TypeVar("M", bound=BaseModel)
# s8 is the report itself.
STEPS = ("s1", "s2", "s3", "s4", "s5", "s6", "s7")
# B-028: a graph root is not always the app; some lockfiles give no edge from the app to dev-only packages.
PATH_NOTE = (
    "Dependency paths start at a package nothing in the SBOM graph depends on: usually the app itself, "
    "but also a package whose parent edge the SBOM does not record, such as a development-only dependency "
    "in some lockfiles. Until an ecosystem plugin adds those edges, such a path starts at that package."
)
BAND_COLOUR = {
    "critical": "#b3261e",
    "high": "#c2410c",
    "medium": "#8a6100",
    "low": "#2f6f3e",
    "info": "#57606a",
}


def _load(run: workspace.Run, name: str, model: type[M]) -> M | None:
    """Return steps/<name>.json through model, or None when the step did not write it."""
    path = run.root / "steps" / f"{name}.json"
    return model.model_validate_json(path.read_text(encoding="utf-8")) if path.is_file() else None


def paths(components: list[str], edges: list[Edge]) -> dict[str, list[str]]:
    """Return the shortest path from a root (a component nothing depends on) to every reachable component."""
    deps: dict[str, list[str]] = {}
    for e in edges:
        deps.setdefault(e.src, []).append(e.dst)
    has_parent = {e.dst for e in edges}
    found = {c: [c] for c in components if c not in has_parent}
    queue = deque(found)
    while queue:
        cur = queue.popleft()
        for nxt in sorted(deps.get(cur, [])):
            if nxt not in found:
                found[nxt] = [*found[cur], nxt]
                queue.append(nxt)
    return found


def build(run: workspace.Run) -> Report:
    """Collect the run's step files into a Report; missing steps are not_run, nothing is filled in."""
    meta_path = run.root / "run.json"
    meta = RunMeta.model_validate_json(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else None
    s1, s2 = _load(run, "s1", S1Result), _load(run, "s2", S2Result)
    s3, s4 = _load(run, "s3", S3Result), _load(run, "s4", S4Result)
    s5, s6 = _load(run, "s5", S5Result), _load(run, "s6", S6Result)
    notes = {"s1": s1, "s2": s2, "s3": s3, "s4": s4, "s5": s5, "s6": s6}
    steps = [
        StepLine(
            step=n,
            status=(meta.steps.get(n, "not_run") if meta else "not_run"),
            notes=getattr(notes.get(n), "notes", []) or [],
        )
        for n in STEPS
    ]
    for line in steps:
        if line.step in notes and notes[line.step] is None:
            line.status = "not_run"
    route = paths([c.purl for c in s2.components], s2.edges) if s2 else {}
    scored = {p.finding: p for p in s4.priorities} if s4 else {}
    vulns = s3.vulns if s3 else []
    order = {p.finding: i for i, p in enumerate(s4.priorities)} if s4 else {}
    vulns = sorted(vulns, key=lambda v: (order.get(v.id, len(order)), v.id))
    findings = [Finding(vuln=v, priority=scored.get(v.id), path=route.get(v.purl, [])) for v in vulns]
    leaks = sorted(s3.secrets if s3 else [], key=lambda k: (order.get(k.id, len(order)), k.id))
    secrets = [SecretFinding(secret=k, priority=scored.get(k.id)) for k in leaks]
    rules = sorted(s3.signals if s3 else [], key=lambda s: (order.get(s.id, len(order)), s.id))
    signals = [SignalFinding(signal=s, priority=scored.get(s.id)) for s in rules]
    cited = {e for v in vulns for e in v.evidence} | {e for k in leaks for e in k.evidence}
    cited |= {e for s in rules for e in s.evidence}
    cited |= {e for p in scored.values() for f in p.factors for e in f.evidence}
    cited |= {s.evidence for s in (s4.intel if s4 else []) if s.evidence}
    opinions = s5.opinions if s5 else []
    inspections, reviews = (s5.inspections, s5.reviews) if s5 else ([], [])
    calls = [r for o in opinions for r in o.calls()] + [r for i in inspections for r in i.calls()]
    calls += [x.review for x in reviews]
    cited |= {e for r in calls for c in (r.data or {}).get("claims", []) for e in c["evidence"]}
    store = evidence.Store(run.root / "evidence.jsonl")
    log = run.root / "audit.jsonl"
    return Report(
        run=run.id,
        target=meta.target if meta else "",
        commit=s1.snapshot.commit if s1 and s1.snapshot else None,
        created=meta.created if meta else None,
        tools=meta.tools if meta else {},
        steps=steps,
        counts={n: r.counts for n, r in (("s2", s2), ("s3", s3), ("s4", s4), ("s5", s5)) if r is not None},
        intel=s4.intel if s4 else [],
        db=s3.db if s3 else None,
        findings=findings,
        secrets=secrets,
        signals=signals,
        opinions=opinions,
        inspections=inspections,
        reviews=reviews,
        evidence={e: _evidence(store, e) for e in sorted(cited)},
        audit_checked=log.is_file(),
        audit_broken=audit.verify(log) if log.is_file() else None,
    )


def _evidence(store: evidence.Store, eid: str) -> EvidenceRef:
    """Return one evidence record, or a reference marked missing."""
    try:
        rec = store.get(eid)
    except KeyError:
        return EvidenceRef(id=eid, kind=None, ref=None)
    return EvidenceRef(id=eid, kind=rec["kind"], ref=rec["ref"], data=rec["data"])


def _num(x: float) -> str:
    """Return a number as plain text that parses back to the same value."""
    if isinstance(x, int):
        return str(x)
    text = repr(float(x))
    return f"{x:.10f}".rstrip("0").rstrip(".") if "e" in text else text


def _k(key: str, value: float) -> str:
    """Return a number in a span keyed for the s8 check (every number equals steps/*.json)."""
    return f'<span data-k="{escape(key)}">{_num(value)}</span>'


def _short(purl: str) -> str:
    """Return name@version from a purl, for paths and headings."""
    body = purl.split(":", 1)[-1].split("?", 1)[0]
    return unquote(body.split("/", 1)[-1]) if "/" in body else unquote(body)


def _advisory_link(adv: str) -> str:
    """Return a link to the advisory's public page when its id has a known home, else the plain id."""
    if adv.startswith("GHSA-"):
        url = f"https://github.com/advisories/{adv}"
    elif adv.startswith("CVE-"):
        url = f"https://nvd.nist.gov/vuln/detail/{adv}"
    else:
        url = f"https://osv.dev/vulnerability/{adv}"
    return f'<a href="{escape(url)}">{escape(adv)}</a>'


def _band(band: str) -> str:
    """Return the band as a word with its colour (text plus colour, frontend.md)."""
    return f'<span class="band" style="--c:{BAND_COLOUR[band]}">{band.capitalize()}</span>'


def _cvss_rows(fid: str, scores: list[Score], chosen: Score | None) -> str:
    """Return one table row per CVSS score, the D57 choice marked."""
    rows = []
    for i, s in enumerate(scores):
        mark = " chosen" if s == chosen else ""
        value = _k(f"f.{fid}.cvss.{i}", s.score) if s.score is not None else "none"
        rows.append(
            f'<tr class="cvss-row{mark}"><td>{escape(s.tool)}</td><td>{escape(s.source)}</td>'
            f"<td>{escape(s.version or 'unknown')}</td><td>{value}</td>"
            f"<td><code>{escape(s.vector or '')}</code></td><td>{'chosen' if mark else ''}</td></tr>"
        )
    return "".join(rows)


def _factor_rows(p: Priority) -> str:
    """Return one table row per score factor: weight, value, grade, basis."""
    return "".join(
        f"<tr><td>{escape(f.name.replace('_', ' '))}</td><td>{f.weight}</td>"
        f"<td>{_k(f'f.{p.finding}.factor.{f.name}', f.value)}</td><td>{escape(f.grade)}</td>"
        f"<td>{escape(f.basis)}</td></tr>"
        for f in p.factors
    )


def _evidence_items(ids: list[str], refs: dict[str, EvidenceRef]) -> str:
    """Return list items for evidence ids: kind, a link to the raw file and the recorded excerpt."""
    items = []
    for eid in ids:
        e = refs[eid]
        if e.kind is None:
            items.append(f"<li>{escape(eid)}: record missing from evidence.jsonl</li>")
            continue
        excerpt = escape(json.dumps(e.data, sort_keys=True))
        items.append(
            f'<li>{escape(eid)} {escape(e.kind)}: <a href="{escape(e.ref or "")}">{escape(e.ref or "")}</a>'
            f" <code>{excerpt}</code></li>"
        )
    return "".join(items)


def _score_head(fid: str, p: Priority | None) -> str:
    """Return the band, score, confidence and overrides line of one finding."""
    if p is None:
        return '<p class="score">not scored (s4 did not run)</p>'
    raw = _k(f"f.{fid}.raw_score", p.raw_score)
    overrides = f" Overrides: {escape(', '.join(p.overrides))} (raw {raw})." if p.overrides else ""
    return (
        f'<p class="score">{_band(p.band)} score {_k(f"f.{fid}.score", p.score)} of 100, '
        f"confidence {_k(f'f.{fid}.confidence', p.confidence)} of 100.{overrides}</p>"
    )


def _factors(p: Priority | None) -> str:
    """Return the score factor table, or nothing when not scored."""
    if p is None:
        return ""
    return (
        '<div class="scroll"><table><caption>Score factors</caption>'
        "<tr><th>Factor</th><th>Weight</th><th>Value</th><th>Grade</th><th>Basis</th></tr>"
        f"{_factor_rows(p)}</table></div>"
    )


def _secret(s: SecretFinding, refs: dict[str, EvidenceRef]) -> str:
    """Return one secret's section: where it is, rule, vendor prefix only, score and evidence."""
    k, p = s.secret, s.priority
    place = "at HEAD" if k.at_head else "history only, not at HEAD"
    if k.test_or_docs:
        place += ", in a test or docs path"
    line = f" line {k.line}" if k.line is not None else ""
    return (
        f'<section class="finding" id="{escape(k.id)}"><h3>{escape(k.id)} {escape(k.rule)} in '
        f"<code>{escape(k.file)}</code>{line}</h3>{_score_head(k.id, p)}"
        f"<dl><dt>Found by</dt><dd>{escape(k.tool)}: {escape(k.description)}</dd>"
        f"<dt>Where</dt><dd>{escape(place)}</dd>"
        f"<dt>Commit</dt><dd>{escape(k.commit[:12]) if k.commit else 'none recorded'}</dd>"
        f"<dt>Shown value</dt><dd>{'prefix ' + escape(k.prefix) if k.prefix else 'nothing (no known prefix)'}"
        "; the value itself is never stored</dd></dl>"
        f"{_factors(p)}<h4>Evidence</h4><ul>{_evidence_items(k.evidence, refs)}</ul></section>"
    )


def _agent_block(title: str, r: AgentResult | None, refs: dict[str, EvidenceRef]) -> str:
    """Return one agent's part of an AI opinion: status, conclusion, claims with evidence links, counts."""
    if r is None:
        return ""
    head = f"<h5>{escape(title)}: {escape(r.status)}</h5>"
    if r.data is None:
        return head + f'<p class="muted">No output used{": " + escape(r.note) if r.note else ""}.</p>'
    d = r.data
    lines = []
    for key in ("affected", "verdict", "breaking_risk"):
        if key in d:
            lines.append(f"<p>{escape(key.replace('_', ' '))}: <strong>{escape(str(d[key]))}</strong></p>")
    for key, label in (("impact", "Impact"), ("behaviour", "Behaviour")):
        if d.get(key):
            lines.append(f"<p>{label}: {escape(d[key])}</p>")
    for key, label in (
        ("conditions", "Conditions"),
        ("missing_checks", "Checks still missing"),
        ("benign", "Harmless explanations"),
        ("unknowns", "Not checked"),
        ("usages", "App usages affected"),
        ("checks", "Checks to run"),
    ):
        if d.get(key):
            lines.append(f"<p>{label}: {escape('; '.join(d[key]))}</p>")
    claims = "".join(
        f"<li>{escape(c['text'])} "
        + escape(" ".join(c["evidence"]))
        + (f" <code>{escape(c['quote'])}</code>" if c.get("quote") else "")
        + "</li>"
        for c in d.get("claims", [])
    )
    if claims:
        ids = sorted({e for c in d.get("claims", []) for e in c["evidence"]})
        lines.append(f"<ul>{claims}</ul><p>Cited evidence:</p><ul>{_evidence_items(ids, refs)}</ul>")
    lines.append(
        f'<p class="muted">{len(r.dropped_claims)} claims dropped by the evidence check; '
        f"{r.masked} values masked before AI analysis.</p>"
    )
    return head + "".join(lines)


def _opinion(o: Opinion | None, refs: dict[str, EvidenceRef]) -> str:
    """Return a finding's AI opinion block (R14), or nothing when no agent looked at it."""
    if o is None:
        return ""
    parts = "".join(
        _agent_block(t, r, refs)
        for t, r in (
            ("Triage Analyst", o.triage),
            ("Challenger", o.challenge),
            ("Triage Analyst rebuttal", o.rebuttal),
        )
    )
    return (
        f'<div class="ai"><h4>AI opinion: {escape(o.label)}</h4>'
        '<p class="muted">Advice from a language model, checked against the evidence by code. '
        f"It never changes the score.</p>{parts}</div>"
    )


def _inspection(i: Inspection | None, refs: dict[str, EvidenceRef]) -> str:
    """Return a flagged package's AI opinion block (R14), or nothing when it was not inspected."""
    if i is None:
        return ""
    base = (
        f"base version {escape(i.base_version)}"
        if i.base_version
        else escape(i.base_note or "no base version")
    )
    parts = "".join(
        _agent_block(t, r, refs)
        for t, r in (
            ("Package Inspector", i.inspection),
            ("Challenger", i.challenge),
            ("Package Inspector rebuttal", i.rebuttal),
        )
    )
    return (
        f'<div class="ai"><h4>AI opinion: {escape(i.label)}</h4>'
        f'<p class="muted">Advice from a language model that read {escape(i.version)} ({base}); '
        f"nothing was run. It never changes the score.</p>{parts}</div>"
    )


def _reviews_part(r: Report) -> str:
    """Return the plan reviews: the Upgrade Reviewer's AI opinion per reviewed plan (R14)."""
    if not r.reviews:
        return ""
    items = "".join(
        f'<div class="ai"><h4>{escape(x.plan)} {escape(x.package)} to {escape(x.to_version)}: '
        f"AI opinion: {escape(x.label)}</h4>{_agent_block('Upgrade Reviewer', x.review, r.evidence)}</div>"
        for x in r.reviews
    )
    return (
        f"<h2>Plan reviews</h2><p>{_k('len.s5.reviews', len(r.reviews))} plans reviewed by a language model "
        "for breaking changes. Advice only: it never changes a plan or its target version.</p>" + items
    )


def _finding(f: Finding, refs: dict[str, EvidenceRef], o: Opinion | None = None) -> str:
    """Return one finding's section, with its AI opinion when there is one."""
    v, p = f.vuln, f.priority
    fid = v.id
    head, factors = _score_head(fid, p), _factors(p)
    # R3-5: a scanner-chosen version never reads as installed.
    unconfirmed = (
        '<p class="warn">Version chosen by the scanner, not confirmed installed.</p>'
        if v.version_source == "scanner"
        else ""
    )
    path = " &gt; ".join(escape(_short(x)) for x in f.path) if f.path else "path unknown"
    ids = v.evidence + [e for x in (p.factors if p else []) if x.name == "exploitability" for e in x.evidence]
    cvss = (
        '<div class="scroll"><table><caption>CVSS scores reported by the tools</caption>'
        "<tr><th>Tool</th><th>Source</th><th>CVSS version</th><th>Base score</th>"
        "<th>Vector</th><th></th></tr>"
        f"{_cvss_rows(fid, v.scores, v.cvss)}</table></div>"
        if v.scores
        else f"<p>No CVSS score from either tool; label {escape(v.severity or 'none')}.</p>"
    )
    return (
        f'<section class="finding" id="{escape(fid)}"><h3>{escape(fid)} {escape(_short(v.purl))} '
        f"{_advisory_link(v.advisory)}</h3>{head}{unconfirmed}"
        f"<p>{escape(v.summary or 'No summary in the advisory records.')}</p>"
        f"<dl><dt>Package</dt><dd><code>{escape(v.purl)}</code></dd>"
        f"<dt>Dependency path</dt><dd>{path}</dd>"
        f"<dt>Found by</dt><dd>{escape(', '.join(v.found_by))}</dd>"
        f"<dt>Also known as</dt><dd>{', '.join(_advisory_link(a) for a in v.aliases) or 'none'}</dd>"
        f"<dt>Fixed in</dt><dd>{escape(', '.join(v.fixed_in) or 'no fixed version listed')}</dd>"
        f"<dt>Files</dt><dd>{escape(', '.join(v.locations) or 'unknown')}</dd></dl>"
        f"{cvss}{factors}<h4>Evidence</h4><ul>{_evidence_items(ids, refs)}</ul>{_opinion(o, refs)}</section>"
    )


def _ai_part(r: Report) -> str:
    """Return the AI summary line: how many findings got an opinion, by which model, values masked."""
    calls = [c for o in r.opinions for c in o.calls()] + [c for i in r.inspections for c in i.calls()]
    calls += [x.review for x in r.reviews]
    if not calls:
        return "<p>AI opinion: none. No agent ran in this run (see step s5).</p>"
    models = ", ".join(sorted({f"{c.provider} {c.model}" for c in calls}))
    masked = sum(c.masked for c in calls)
    dropped = sum(len(c.dropped_claims) for c in calls)
    fell_back = [c for c in calls if any(a != f"{c.provider} {c.model}" for a in c.answered_by)]
    other = ", ".join(sorted({a for c in fell_back for a in c.answered_by if a != f"{c.provider} {c.model}"}))
    fallback = (
        f' <strong class="warn">{len(fell_back)} agent calls were answered in part by the fallback model '
        f"({escape(other)}).</strong>"
        if fell_back
        else ""
    )
    return (
        f"<p>AI opinion on {_k('len.s5.opinions', len(r.opinions))} findings, "
        f"{_k('len.s5.inspections', len(r.inspections))} flagged packages and "
        f"{_k('len.s5.reviews', len(r.reviews))} plans from {escape(models)}: "
        f"advice shown beside the facts, never used in a score. {dropped} claims dropped by the evidence "
        f"check. {masked} values masked before AI analysis.{fallback}</p>"
    )


CSS = """
:root{--bg:#fbfbf9;--fg:#1d1f21;--muted:#5b6168;--line:#d9dcd6;--card:#ffffff;--warn:#8a3b00}
@media (prefers-color-scheme:dark){:root{--bg:#141618;--fg:#e8e6e1;--muted:#a3a8ad;
--line:#33383c;--card:#1c1f22;--warn:#f0a35e}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:16px}
h1{font-size:1.6rem;margin:.5rem 0}h2{margin-top:2rem;border-bottom:1px solid var(--line)}
.meta,caption,.muted{color:var(--muted)}caption{text-align:left;padding:.25rem 0}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:.5rem 0}
th,td{border-bottom:1px solid var(--line);padding:.5rem;text-align:left;vertical-align:top}
.finding{background:var(--card);border:1px solid var(--line);border-radius:6px;
padding:12px 16px;margin:16px 0}
.band{font-weight:700;color:var(--c);border-left:4px solid var(--c);padding-left:6px}
.warn{color:var(--warn)}code{font-size:.85em;overflow-wrap:anywhere}
a{color:inherit;text-decoration:underline}a:focus-visible{outline:3px solid #1a73e8;outline-offset:2px}
td a{display:inline-block;min-height:44px;padding:10px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.25rem 1rem}dd{margin:0;overflow-wrap:anywhere}
.cvss-row.chosen{font-weight:600}
.ai{border-left:4px solid var(--muted);padding-left:12px;margin-top:12px}
@media (max-width:600px){dl{grid-template-columns:1fr}dt{font-weight:600}}
@media (prefers-reduced-motion:reduce){*{transition:none;animation:none}}
"""


def _overview_score(fid: str, p: Priority | None) -> str:
    """Return the band and score cell of a findings or secrets table."""
    if p is None:
        return "not scored"
    return f"{_band(p.band)} {_k(f'o.{fid}.score', p.score)}"


def _secrets_part(r: Report) -> str:
    """Return the secrets table and sections; values are never shown, only a vendor prefix."""
    if not r.secrets:
        return "<h2>Secrets</h2><p>No committed secret found, or the leak scan did not run (see Steps).</p>"
    rows = "".join(
        f'<tr><td><a href="#{escape(s.secret.id)}">{escape(s.secret.id)}</a></td>'
        f"<td>{_overview_score(s.secret.id, s.priority)}</td>"
        f"<td>{escape(s.secret.rule)}</td><td><code>{escape(s.secret.file)}</code></td>"
        f"<td>{'HEAD' if s.secret.at_head else 'history only'}</td></tr>"
        for s in r.secrets
    )
    return (
        "<h2>Secrets</h2><p>Values are never stored or shown; a known vendor prefix is the most kept. "
        "Rotate each credential and remove it; history keeps it until rewritten.</p>"
        '<div class="scroll"><table><tr><th>Secret</th><th>Band and score</th><th>Rule</th><th>File</th>'
        f"<th>Where</th></tr>{rows}</table></div>"
        f"{''.join(_secret(s, r.evidence) for s in r.secrets)}"
    )


def _signal(s: SignalFinding, refs: dict[str, EvidenceRef], i: Inspection | None = None) -> str:
    """Return one signal's section: rule, file and line, what matched, score, evidence, inspection."""
    g, p = s.signal, s.priority
    return (
        f'<section class="finding" id="{escape(g.id)}"><h3>{escape(g.id)} {escape(g.title)}</h3>'
        f"{_score_head(g.id, p)}<dl><dt>Rule</dt>"
        f"<dd>{escape(g.rule)} ({escape(g.pattern.replace('_', ' '))})</dd>"
        f"<dt>Where</dt><dd><code>{escape(g.file)}</code> {f'line {g.line}' if g.line else 'whole file'}</dd>"
        f"{_package_line(g)}"
        f"<dt>Matched</dt><dd><code>{escape(g.detail)}</code></dd></dl>"
        f"{_factors(p)}<h4>Evidence</h4><ul>{_evidence_items(g.evidence, refs)}</ul>"
        f"{_inspection(i, refs)}</section>"
    )


def _package_line(g: Signal) -> str:
    """Return the package and dev-or-production row of a package signal, or nothing."""
    if g.target != "package":
        return ""
    use = "unknown" if g.dev is None else "dev only" if g.dev else "production"
    pkg = f"<code>{escape(g.purl)}</code>, " if g.purl else ""
    return f"<dt>Package</dt><dd>{pkg}{use}</dd>"


def _signals_part(r: Report) -> str:
    """Return the signals table and sections (Dockerfile, CI and package rules)."""
    if not r.signals:
        return "<h2>Signals</h2><p>No Dockerfile, CI or package signal found.</p>"
    inspected = {i.finding: i for i in r.inspections}
    rows = "".join(
        f'<tr><td><a href="#{escape(s.signal.id)}">{escape(s.signal.id)}</a></td>'
        f"<td>{_overview_score(s.signal.id, s.priority)}</td><td>{escape(s.signal.rule)}</td>"
        f"<td><code>{escape(s.signal.file)}</code></td><td>{s.signal.line}</td></tr>"
        for s in r.signals
    )
    return (
        '<h2>Signals</h2><div class="scroll"><table><tr><th>Signal</th><th>Band and score</th><th>Rule</th>'
        f"<th>File</th><th>Line</th></tr>{rows}</table></div>"
        f"{''.join(_signal(s, r.evidence, inspected.get(s.signal.id)) for s in r.signals)}"
    )


def render(r: Report) -> str:
    """Return report.html for a Report: plain HTML and inline CSS, no scripts or outside requests."""
    pri = [f.priority for f in r.findings if f.priority is not None]
    unknown = {
        name: sum(any(x.name == name and x.grade == "unknown" for x in p.factors) for p in pri)
        for name in ("reachability", "exposure")
    }
    steps = "".join(
        f"<tr><td>{s.step}</td><td>{escape(s.status.replace('_', ' '))}</td>"
        f"<td>{'<br>'.join(escape(n) for n in s.notes)}</td></tr>"
        for s in r.steps
    )
    counts = "".join(
        f"<tr><td>{n}</td><td>{escape(k.replace('_', ' '))}</td><td>{_k(f'count.{n}.{k}', v)}</td></tr>"
        for n, table in r.counts.items()
        for k, v in table.items()
    )
    intel = (
        "".join(
            f"<li>{escape(s.name.upper())}: {escape(s.status.replace('_', ' '))}"
            f"{', catalog ' + escape(s.version) if s.version and s.name == 'kev' else ''}"
            f"{', scores dated ' + escape(s.version) if s.version and s.name == 'epss' else ''}"
            f"{', cache day ' + escape(s.day) if s.day else ''}{'; ' + escape(s.note) if s.note else ''}</li>"
            for s in r.intel
        )
        or "<li>No intel lookup in this run (s4 not run).</li>"
    )
    flags = (
        f'<p class="warn">Reachability is unknown for {unknown["reachability"]} of {len(pri)} findings and '
        f"exposure for {unknown['exposure']}: those factors use their priors, so the order rests mostly on "
        "severity and exploitation data. Confidence shows how much of each score is known.</p>"
        if pri
        else ""
    )
    rows = "".join(
        f'<tr><td><a href="#{escape(f.vuln.id)}">{escape(f.vuln.id)}</a></td>'
        f"<td>{_overview_score(f.vuln.id, f.priority)}</td>"
        f"<td>{escape(_short(f.vuln.purl))}</td><td>{escape(f.vuln.advisory)}</td>"
        f"<td>{'KEV' if f.priority and f.priority.kev else ''}</td>"
        f"<td>{escape(', '.join(f.vuln.fixed_in[:2]) or 'none listed')}</td></tr>"
        for f in r.findings
    )
    audit_line = (
        "Audit chain: not checked (no audit.jsonl)."
        if not r.audit_checked
        else "Audit chain: intact."
        if r.audit_broken is None
        else f'<strong class="warn">Audit chain: broken at line {r.audit_broken} of audit.jsonl.</strong>'
    )
    db = (
        f"Vulnerability database snapshot {escape(r.db.snapshot)}."
        if r.db
        else "No vulnerability database used."
    )
    tools = ", ".join(f"{escape(k)} {escape(v)}" for k, v in sorted(r.tools.items()))
    opinion = {o.finding: o for o in r.opinions}
    body = (
        f'<h1>Supply Guardian report</h1><p class="meta">Target {escape(r.target)}'
        f"{' at ' + escape(r.commit) if r.commit else ''}. Run {escape(r.run)}"
        f"{f', created {r.created:%Y-%m-%d %H:%M} UTC' if r.created else ''}. "
        f"Tools: {tools}. {db}</p>"
        '<h2>Steps</h2><div class="scroll"><table><tr><th>Step</th><th>Status</th><th>Notes</th></tr>'
        f"{steps}</table></div>"
        f"{_ai_part(r)}"
        f'<h2>Counts</h2><div class="scroll"><table><tr><th>Step</th><th>What</th><th>Count</th></tr>{counts}'
        f"<tr><td>s3</td><td>findings listed below</td><td>{_k('len.s3.vulns', len(r.findings))}</td></tr>"
        "</table></div>"
        f"<h2>Exploitation data</h2><ul>{intel}</ul>{flags}"
        "<h2>Findings, highest score first</h2>"
        f"<p>{PATH_NOTE}</p>"
        '<div class="scroll"><table>'
        "<tr><th>Finding</th><th>Band and score</th>"
        f"<th>Package</th><th>Advisory</th><th>KEV</th><th>Fixed in</th></tr>{rows}</table></div>"
        f"{''.join(_finding(f, r.evidence, opinion.get(f.vuln.id)) for f in r.findings)}"
        f"{_secrets_part(r)}{_signals_part(r)}{_reviews_part(r)}"
        f"<h2>Integrity</h2><p>{audit_line}</p>"
    )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Supply Guardian report {escape(r.run)}</title><style>{CSS}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )


def write(run: workspace.Run, r: Report) -> list[str]:
    """Write report.json and report.html at the run root; return their names."""
    run.write_json("report.json", r)
    workspace.write_atomic(run.root / "report.html", render(r).encode("utf-8"))
    return ["report.json", "report.html"]
