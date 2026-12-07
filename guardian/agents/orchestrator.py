"""Plain-code orchestrator: who runs (R1), the Challenger rule, one rebuttal round, disputes shown (R9)."""

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal

from guardian.agents import packages
from guardian.agents.harness import Env, Task, run_agent
from guardian.agents.specs import CHALLENGER, INSPECTOR, REVIEWER, TRIAGE, AgentSpec
from guardian.core import report
from guardian.core.models import (
    AgentResult,
    Inspection,
    Opinion,
    Plan,
    Priority,
    Review,
    S2Result,
    S3Result,
    S4Result,
    Signal,
    Vuln,
)

USED = ("ok", "masked")


def worst_case(agents: dict[str, Any]) -> int:
    """Most agent calls one run can make: triage, inspections, challenges, rebuttals, reviews (D73)."""
    first = int(agents["triage_top_n"]) + int(agents["inspect_max"])
    return first + 2 * min(int(agents["challenge_max"]), first) + int(agents["review_max"])


def select(s4: S4Result, agents: dict[str, Any]) -> list[Priority]:
    """Top triage_top_n eligible findings by score, ties by id; secrets and signals never qualify (R1)."""
    ranked = sorted((p for p in s4.priorities if TRIAGE.eligible(p)), key=lambda p: (-p.score, p.finding))
    return ranked[: int(agents["triage_top_n"])]


def challenged(opinions: Sequence[Opinion], agents: dict[str, Any]) -> list[Opinion]:
    """Triaged findings the Challenger rule picks: 'no' first, then score at least the minimum or KEV."""
    rule = [
        o
        for o in opinions
        if o.triage.status in USED
        and o.triage.data is not None
        and (o.triage.data["affected"] == "no" or o.score >= agents["challenge_min_score"] or o.kev)
    ]
    rule.sort(key=lambda o: (o.triage.data is None or o.triage.data["affected"] != "no", -o.score, o.finding))
    return rule[: int(agents["challenge_max"])]


def task_inputs(p: Priority, v: Vuln, s2: S2Result | None, route: dict[str, list[str]]) -> dict[str, Any]:
    """The task document for one finding: scanner facts plus the advisory text (data, R5)."""
    comp = next((c for c in s2.components if c.purl == v.purl), None) if s2 else None
    reach = next((f for f in p.factors if f.name == "reachability"), None)
    return {
        "finding": v.id,
        "package": v.purl,
        "advisory": v.advisory,
        "aliases": v.aliases,
        "summary": v.summary,
        "severity": v.severity,
        "fixed_in": v.fixed_in,
        "score": p.score,
        "kev": p.kev,
        "direct": comp.direct if comp else None,
        "dev_only": comp.dev if comp else None,
        "dependency_path": route.get(v.purl, []),
        "reachability": reach.basis if reach else None,
        "locations": v.locations,
    }


def _evidence(p: Priority, v: Vuln) -> frozenset[str]:
    """Evidence ids the finding owns: the vulnerability's and its score factors'."""
    return frozenset(v.evidence) | {e for f in p.factors for e in f.evidence}


def _cited(r: AgentResult | None) -> set[str]:
    """Evidence ids an agent's kept claims cite."""
    return {e for c in ((r.data if r else None) or {}).get("claims", []) for e in c["evidence"]}


def _parallel(env: Env, jobs: list[tuple[AgentSpec, Task]]) -> list[AgentResult]:
    """Run agent jobs on up to [agents] parallel threads; results in job order."""
    workers = max(1, int(env.agents["parallel"]))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda j: run_agent(j[0], j[1], env), jobs))


def _verdict(r: AgentResult) -> str | None:
    """Return a challenge's verdict, or None without data."""
    return (r.data or {}).get("verdict")


Outcome = Literal["no_opinion", "triaged", "agreed", "disputed"]


def outcome(o: Opinion) -> tuple[Outcome, str]:
    """Return (outcome, label shown after "AI opinion:"); code, not a model, names a dispute (R9)."""
    if o.triage.status not in USED or o.triage.data is None:
        return "no_opinion", f"none (triage {o.triage.status})"
    affected = o.triage.data["affected"]
    ch = o.challenge
    if ch is None or ch.status not in USED or ch.data is None:
        return "triaged", f"affected {affected}"
    if ch.data["verdict"] == "disagree":
        return "disputed", "disputed: triage and challenger disagree"
    if ch.data["verdict"] == "agree":
        label = "likely not affected (AI)" if affected == "no" else f"affected {affected}, challenge agreed"
        return "agreed", label
    return "triaged", f"affected {affected}, challenge unclear"


def investigate(
    env: Env,
    s2: S2Result | None,
    s3: S3Result,
    s4: S4Result,
    run: Callable[..., list[AgentResult]] = _parallel,
) -> list[Opinion]:
    """Triage the selected findings, challenge by rule, one rebuttal; no model decides."""
    vulns = {v.id: v for v in s3.vulns}
    route = report.paths([c.purl for c in s2.components], s2.edges) if s2 else {}
    chosen = [p for p in select(s4, dict(env.agents)) if p.finding in vulns]
    tasks = {
        p.finding: Task(
            p.finding,
            vulns[p.finding].purl,
            task_inputs(p, vulns[p.finding], s2, route),
            _evidence(p, vulns[p.finding]),
        )
        for p in chosen
    }
    triaged = run(env, [(TRIAGE, tasks[p.finding]) for p in chosen])
    opinions = [
        Opinion(finding=p.finding, score=p.score, kev=p.kev, triage=r, outcome="no_opinion", label="")
        for p, r in zip(chosen, triaged, strict=True)
    ]
    picked = challenged(opinions, dict(env.agents))
    jobs = []
    for o in picked:
        t = tasks[o.finding]
        jobs.append(
            (
                CHALLENGER,
                Task(t.finding, t.purl, {**t.inputs, "triage": o.triage.data}, t.evidence | _cited(o.triage)),
            )
        )
    for o, r in zip(picked, run(env, jobs), strict=True):
        o.challenge = r
    rebut = [(o, c) for o in picked if (c := o.challenge) and c.status in USED and _verdict(c) == "disagree"]
    jobs = []
    for o, c in rebut:
        t = tasks[o.finding]
        inputs = {**t.inputs, "your_triage": o.triage.data, "challenge": c.data}
        evidence = t.evidence | _cited(o.triage) | _cited(c)
        jobs.append((TRIAGE, Task(t.finding, t.purl, inputs, evidence, "rebuttal")))
    for (o, _), r in zip(rebut, run(env, jobs), strict=True):
        o.rebuttal = r
    for o in opinions:
        o.outcome, o.label = outcome(o)
    return opinions


def select_packages(
    s3: S3Result, s4: S4Result, agents: dict[str, Any]
) -> list[tuple[Priority, list[Signal]]]:
    """Top inspect_max flagged packages by their highest signal score; CI and container signals never (R1)."""
    prio = {p.finding: p for p in s4.priorities if INSPECTOR.eligible(p)}
    by_purl: dict[str, list[Signal]] = {}
    for s in s3.signals:
        if s.target == "package" and s.purl and s.id in prio:
            by_purl.setdefault(s.purl, []).append(s)
    top = [(max((prio[s.id] for s in group), key=lambda p: p.score), group) for group in by_purl.values()]
    top.sort(key=lambda t: (-t[0].score, t[0].finding))
    return top[: int(agents["inspect_max"])]


def select_plans(plans: Sequence[Plan], s4: S4Result, agents: dict[str, Any]) -> list[Plan]:
    """Top review_max actionable plans: major upgrades first, then by highest finding score (D73)."""
    score = {p.finding: p.score for p in s4.priorities}
    ok = [p for p in plans if REVIEWER.eligible(p)]
    ok.sort(key=lambda p: (not p.major, -max((score.get(t, 0.0) for t in p.targets), default=0.0), p.id))
    return ok[: int(agents["review_max"])]


def inspection_outcome(i: Inspection) -> tuple[Literal["no_opinion", "inspected", "agreed", "disputed"], str]:
    """Return (outcome, label) for an inspection; code, not a model, names a dispute (R9)."""
    if i.inspection.status not in USED or i.inspection.data is None:
        return "no_opinion", f"none (inspection {i.inspection.status})"
    verdict = i.inspection.data["verdict"]
    ch = i.challenge
    if ch is None or ch.status not in USED or ch.data is None:
        return "inspected", verdict
    if ch.data["verdict"] == "disagree":
        return "disputed", "disputed: inspector and challenger disagree"
    if ch.data["verdict"] == "agree":
        return "agreed", "likely benign (AI)" if verdict == "benign" else f"{verdict}, challenge agreed"
    return "inspected", f"{verdict}, challenge unclear"


def inspect(
    env: Env,
    s3: S3Result,
    s4: S4Result,
    challenges_left: int,
    run: Callable[..., list[AgentResult]] = _parallel,
) -> list[Inspection]:
    """Inspect the chosen flagged packages; challenge 'benign' or high scores within the cap; one rebuttal."""
    chosen = select_packages(s3, s4, dict(env.agents))
    built = [packages.inspection_task(env, p, group) for p, group in chosen]
    results = run(env, [(INSPECTOR, task) for task, _, _ in built])
    found = [
        Inspection(
            finding=p.finding,
            purl=str(group[0].purl),
            score=p.score,
            version=str(task.inputs["version"]),
            base_version=base,
            base_note=None if base else note,
            inspection=r,
            outcome="no_opinion",
            label="",
        )
        for (p, group), (task, base, note), r in zip(chosen, built, results, strict=True)
    ]
    tasks = {i.finding: t for i, (t, _, _) in zip(found, built, strict=True)}
    minimum = env.agents["challenge_min_score"]
    picked = [
        i
        for i in found
        if i.inspection.status in USED
        and i.inspection.data is not None
        and (i.inspection.data["verdict"] == "benign" or i.score >= minimum)
    ]
    picked.sort(
        key=lambda i: (i.inspection.data is None or i.inspection.data["verdict"] != "benign", -i.score)
    )
    picked = picked[: max(0, challenges_left)]
    jobs = []
    for i in picked:
        t = tasks[i.finding]
        inputs = {**t.inputs, "inspection": i.inspection.data}
        jobs.append((CHALLENGER, Task(t.finding, t.purl, inputs, t.evidence | _cited(i.inspection))))
    for i, r in zip(picked, run(env, jobs), strict=True):
        i.challenge = r
    rebut = [(i, c) for i in picked if (c := i.challenge) and c.status in USED and _verdict(c) == "disagree"]
    jobs = []
    for i, c in rebut:
        t = tasks[i.finding]
        inputs = {**t.inputs, "your_inspection": i.inspection.data, "challenge": c.data}
        evidence = t.evidence | _cited(i.inspection) | _cited(c)
        jobs.append((INSPECTOR, Task(t.finding, t.purl, inputs, evidence, "rebuttal")))
    for (i, _), r in zip(rebut, run(env, jobs), strict=True):
        i.rebuttal = r
    for i in found:
        i.outcome, i.label = inspection_outcome(i)
    return found


def review(
    env: Env, plans: Sequence[Plan], s4: S4Result, run: Callable[..., list[AgentResult]] = _parallel
) -> list[Review]:
    """Review the top review_max actionable plans (D73); plan code never reads the result (R8)."""
    chosen = select_plans(plans, s4, dict(env.agents))
    score = {p.finding: p.score for p in s4.priorities}
    results = run(env, [(REVIEWER, packages.review_task(env, p, score)) for p in chosen])
    out = []
    for p, r in zip(chosen, results, strict=True):
        risk = (r.data or {}).get("breaking_risk") if r.status in USED else None
        label = f"breaking risk {risk}" if risk else f"none (review {r.status})"
        out.append(
            Review(plan=p.id, package=str(p.package), to_version=str(p.to_version), review=r, label=label)
        )
    return out
