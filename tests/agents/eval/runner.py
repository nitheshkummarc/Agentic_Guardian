"""Agent eval runner: each labelled case runs N times through run_agent; counts, never percentages.

Live use (needs the [agents] provider key in .env): `uv run python -m tests.agents.eval.runner --runs 3`.
Without a key it writes a not_run record. Tests drive it with a scripted model.
"""

import argparse
import json
import sys
import time
import tomllib
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from guardian.agents import orchestrator
from guardian.agents.harness import Env, Task, run_agent
from guardian.agents.specs import CHALLENGER, TRIAGE, AgentSpec
from guardian.core import config, evidence, identity, plugins, workspace
from guardian.core.context import Ctx
from guardian.core.llm import Model
from guardian.core.models import Component, Edge, Priority, S2Result, Vuln
from guardian.steps import s5_investigate
from tests.fixtures import build

CASES = Path(__file__).with_name("cases.toml")
RESULTS = workspace.ROOT / "results" / "16-triage-agents" / "raw"
SPECS: dict[str, AgentSpec] = {"triage_analyst": TRIAGE, "challenger": CHALLENGER}
# Field holding each agent's conclusion.
ANSWER = {"triage_analyst": "affected", "challenger": "verdict"}
# Per-case stage deadline for live evals: free-tier rate-limit waits (HTTP 429) must not end a case as budget.
EVAL_BUDGET_S = 900


def load(path: Path = CASES) -> list[dict[str, Any]]:
    """Return the cases; a challenger case gets its base case's finding and files merged in."""
    cases: list[dict[str, Any]] = tomllib.loads(path.read_text(encoding="utf-8"))["case"]
    by_id = {c["id"]: c for c in cases}
    for c in cases:
        if "base" in c:
            base = by_id[c["base"]]
            c["finding"] = base["finding"]
            c["files"] = {**base["files"], **c.get("extra_files", {})}
    return cases


@dataclass
class Outcome:
    """One run of one case: the answer, whether it matched the label, and the egress check."""

    case: str
    status: str
    answer: str | None
    matched: bool
    masked: int = 0
    leaked: list[str] = field(default_factory=list)
    answered_by: list[str] = field(default_factory=list)


def _purl_name(purl: str) -> str:
    """Return the display name of a purl (namespace/name)."""
    p = identity.parse_purl(purl)
    return f"{p.namespace}/{p.name}" if p.namespace else p.name


def _build(case: dict[str, Any], root: Path) -> tuple[Ctx, Task, dict[str, str]]:
    """Write the case repo and a run with s2 and the finding's evidence; return ctx, task, planted keys."""
    secrets = build.fake_secrets()
    run = workspace.new_run(root)
    src = run.root / "src"
    for rel, text in case["files"].items():
        for name, value in secrets.items():
            text = text.replace("{{" + name + "}}", value)
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(text, encoding="utf-8")
    f = case["finding"]
    store = evidence.Store(run.root / "evidence.jsonl")
    eid = store.add(
        "vuln_match", "raw/grype.json", {"text": f"{f['advisory']} {f['package']}: {f['summary']}"}
    )
    path = f.get("path") or ["pkg:generic/app@1.0.0", f["package"]]
    comps = [
        Component(
            purl=p,
            type=identity.parse_purl(p).type,
            name=_purl_name(p),
            version=identity.parse_purl(p).version,
            locations=[],
            direct=f["direct"] if p == f["package"] else None,
            dev=f["dev_only"] if p == f["package"] else None,
            found_by=["eval"],
            evidence=[eid],
        )
        for p in path
    ]
    edges = [Edge(src=a, dst=b, source="eval") for a, b in zip(path, path[1:], strict=False)]
    s2 = S2Result(status="ok", components=comps, edges=edges)
    run.write_step("s2", s2)
    vuln = Vuln(
        id="V0001",
        purl=f["package"],
        advisory=f["advisory"],
        aliases=f["aliases"],
        found_by=["eval"],
        severity=f["severity"],
        scores=[],
        cvss=None,
        fixed_in=f["fixed_in"],
        version_source="inventory",
        locations=[],
        summary=f["summary"],
        evidence=[eid],
    )
    prio = Priority(
        finding="V0001",
        kind="vuln",
        score=70.0,
        raw_score=70.0,
        band="high",
        confidence=100,
        confirmed=True,
        kev=None,
        overrides=[],
        factors=[],
    )
    route = {c.purl: path[: path.index(c.purl) + 1] for c in comps}
    inputs = orchestrator.task_inputs(prio, vuln, s2, route)
    if case["agent"] == "challenger":
        triage = {"conditions": [], **case["triage"]}
        inputs = {**inputs, "triage": triage}
    ctx = Ctx(run, config.load(), store, src)
    planted = {n: secrets[n] for n in case.get("egress", [])}
    return ctx, Task("V0001", f["package"], inputs, frozenset({eid})), planted


def run_case(case: dict[str, Any], model: Model, root: Path, budget_s: float | None = None) -> Outcome:
    """Run one case once with model; an egress case also checks no planted value left the snapshot."""
    ctx, task, planted = _build(case, root)
    cfg = ctx.config["agents"]
    deadline = time.monotonic() + float(budget_s if budget_s is not None else cfg["budget_s"])
    env = Env(ctx, plugins.discover(), model, cfg, deadline)
    res = run_agent(SPECS[case["agent"]], task, env)
    answer = (res.data or {}).get(ANSWER[case["agent"]])
    written = "\n".join(
        p.read_text(encoding="utf-8", errors="replace")
        for p in ctx.run.root.rglob("*")
        if p.is_file() and p.relative_to(ctx.run.root).parts[0] != "src"
    )
    leaked = [n for n, v in planted.items() if v in written]
    return Outcome(
        case["id"], res.status, answer, answer == case["expect"], res.masked, leaked, res.answered_by
    )


def evaluate(
    cases: list[dict[str, Any]],
    model: Model,
    root: Path,
    runs: int = 3,
    budget_s: float | None = None,
    models: dict[str, Model] | None = None,
) -> dict[str, Any]:
    """Run every case runs times (models: per-agent overrides); return counts per agent, split; outcomes."""
    per = models or {}
    outcomes = [
        run_case(c, per.get(c["agent"], model), root / f"{c['id']}-{n}", budget_s)
        for c in cases
        for n in range(runs)
    ]
    split = {c["id"]: (c["agent"], c["split"]) for c in cases}
    counts: Counter[str] = Counter()
    for o in outcomes:
        agent, part = split[o.case]
        counts[f"{agent}.{part}.runs"] += 1
        counts[f"{agent}.{part}.matched"] += o.matched
    return {
        "provider": getattr(model, "provider", None),
        "model": getattr(model, "model", None),
        "agent_models": {a: f"{m.provider} {m.model}" for a, m in per.items()},
        "date": datetime.now(UTC).date().isoformat(),
        "runs_per_case": runs,
        "counts": dict(sorted(counts.items())),
        "leaks": sum(len(o.leaked) for o in outcomes),
        "outcomes": [o.__dict__ for o in outcomes],
    }


def lines(report: dict[str, Any]) -> list[str]:
    """Return "matched the label in X of Y runs (model, date)" per agent and split."""
    c = report["counts"]
    out = []
    for agent in ANSWER:
        name = report.get("agent_models", {}).get(agent) or f"{report['provider']} {report['model']}"
        for part in ("tune", "holdout"):
            if f"{agent}.{part}.runs" in c:
                out.append(
                    f"{agent} {part}: matched the label in {c[f'{agent}.{part}.matched']} of "
                    f"{c[f'{agent}.{part}.runs']} runs ({name}, {report['date']})"
                )
    return out


def main(argv: list[str] | None = None) -> int:
    """Run the eval on the live model (no replay cache: each run asks again), or record not_run."""
    ap = argparse.ArgumentParser(
        description="Run the labelled agent eval cases against the configured model."
    )
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--split", choices=("tune", "holdout", "all"), default="all")
    ap.add_argument("--model", help="model id for the Triage Analyst instead of the pinned one")
    ap.add_argument("--challenger-model", help="model id for the Challenger instead of the pinned one")
    args = ap.parse_args(argv)
    cfg = config.load()
    if args.model:
        cfg["agents"]["model"] = args.model
    if args.challenger_model:
        cfg["agents"]["challenger_model"] = args.challenger_model
    RESULTS.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    model, why = s5_investigate.default_model(cfg, replay=False)
    if model is None:
        record = {"status": "not_run", "reason": why, "provider": cfg["agents"]["provider"], "date": stamp}
        (RESULTS / f"eval-{stamp}.json").write_text(json.dumps(record, indent=1), encoding="utf-8")
        print(f"eval not_run: {why}")
        return 2
    cases = [c for c in load() if args.split in ("all", c["split"])]
    models = s5_investigate.role_models(cfg, replay=False)
    report = evaluate(cases, model, workspace.cache_dir("eval", stamp), args.runs, EVAL_BUDGET_S, models)
    (RESULTS / f"eval-{stamp}.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("\n".join(lines(report)) + f"\nleaked values: {report['leaks']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
