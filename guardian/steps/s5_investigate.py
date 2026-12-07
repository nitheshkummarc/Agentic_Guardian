"""s5 investigate: AI opinions on selected vulnerability findings through the harness; never a score."""

import contextlib
import time
from collections import Counter
from collections.abc import Mapping
from typing import Any

from guardian.agents import orchestrator, recorder
from guardian.agents.harness import Env
from guardian.core import evidence, llm, pipeline
from guardian.core.context import Ctx
from guardian.core.llm import Model
from guardian.core.models import PlansResult, S2Result, S3Result, S4Result, S5Result
from guardian.core.plugins import Registry
from guardian.core.workspace import Run


def default_model(
    cfg: dict[str, Any], role: str = "", replay: bool | None = None
) -> tuple[Model | None, str]:
    """Return the role's client, the fallback behind it and the replay cache on top; or (None, why)."""
    try:
        client = llm.client(cfg, role=role)
    except llm.LlmError as e:
        return None, f"agents not run: {e}"
    model: Model = client
    with contextlib.suppress(llm.LlmError):  # no fallback key or model: the agent's own model alone
        model = llm.Fallback(client, llm.client(cfg, role="fallback"))
    if cfg["agents"]["replay_cache"] if replay is None else replay:
        return recorder.Replay(model, client.provider, client.model), ""
    return model, ""


def role_models(cfg: dict[str, Any], replay: bool | None = None) -> dict[str, Model]:
    """Return the per-agent models [agents] names (the Challenger's); agents without one use the default."""
    model, _ = default_model(cfg, "challenger", replay)
    return {"challenger": model} if model is not None else {}


def investigate(
    run: Run,
    cfg: dict[str, Any],
    registry: Registry,
    model: Model | None,
    why_not: str = "",
    models: Mapping[str, Model] | None = None,
) -> S5Result:
    """Run the agent stage within budget_s and write steps/s5.json; a crash here is failed, never a stop."""
    agents = cfg["agents"]
    res = S5Result(
        status="not_run",
        provider=getattr(model, "provider", None),
        model=getattr(model, "model", None),
        worst_case=orchestrator.worst_case(agents),
    )
    try:
        s3, s4 = run.read_step("s3", S3Result), run.read_step("s4", S4Result)
        s2 = run.read_step("s2", S2Result) if (run.root / "steps" / "s2.json").is_file() else None
        res.counts["eligible"] = sum(1 for p in s4.priorities if p.kind == "vuln")
        # The plans step runs first so the Upgrade Reviewer has plans to read (D74).
        plans = (
            run.read_step("plans", PlansResult).plans if (run.root / "steps" / "plans.json").is_file() else []
        )
        if model is None:
            res.notes.append(why_not or "agents not run: no model configured")
        else:
            ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")
            env = Env(
                ctx, registry, model, agents, time.monotonic() + float(agents["budget_s"]), "", models or {}
            )
            res.opinions = orchestrator.investigate(env, s2, s3, s4)
            used = sum(o.challenge is not None for o in res.opinions)
            left = int(agents["challenge_max"]) - used
            res.inspections = orchestrator.inspect(env, s3, s4, left)
            res.reviews = orchestrator.review(env, plans, s4)
            unreviewed = sum(1 for p in plans if p.kind == "actionable") - len(res.reviews)
            if unreviewed > 0:
                res.notes.append(
                    f"{unreviewed} actionable plans not reviewed: review_max {agents['review_max']}"
                )
            res.status = "ok"
    except Exception as e:  # noqa: BLE001 - R11: the pipeline finishes with the same scores
        res.status = "failed"
        res.notes.append(f"agent stage failed: {type(e).__name__}: {e}")
    calls = [r for o in res.opinions for r in o.calls()] + [r for i in res.inspections for r in i.calls()]
    calls += [r.review for r in res.reviews]
    res.counts.update({f"calls_{k}": v for k, v in sorted(Counter(r.status for r in calls).items())})
    res.counts["calls"] = sum(1 for r in calls if r.status != "not_run")
    res.counts.update(
        {f"outcome_{k}": v for k, v in sorted(Counter(o.outcome for o in res.opinions).items())}
    )
    res.counts.update(
        {f"inspection_{k}": v for k, v in sorted(Counter(i.outcome for i in res.inspections).items())}
    )
    res.counts["reviews"] = len(res.reviews)
    run.write_step("s5", res)
    pipeline.record_status(run, "s5", res.status)
    return res
