"""Plain-code orchestrator: who runs (R1), the Challenger rule, one rebuttal round, disputes shown (R9)."""

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Literal

from guardian.agents.harness import Env, Task, run_agent
from guardian.agents.specs import CHALLENGER, TRIAGE, AgentSpec
from guardian.core import report
from guardian.core.models import AgentResult, Opinion, Priority, S2Result, S3Result, S4Result, Vuln

USED = ("ok", "masked")


def worst_case(agents: dict[str, Any]) -> int:
    """Most agent calls one run can make with these limits: triage, challenges and rebuttals."""
    return int(agents["triage_top_n"]) + 2 * min(int(agents["challenge_max"]), int(agents["triage_top_n"]))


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
