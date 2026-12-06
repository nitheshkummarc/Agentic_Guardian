"""s5 investigate: AI opinions on selected vulnerability findings through the harness; never a score."""

import time
from collections import Counter
from typing import Any

from guardian.agents import orchestrator, recorder
from guardian.agents.harness import Env
from guardian.core import evidence, llm, pipeline
from guardian.core.context import Ctx
from guardian.core.llm import Model
from guardian.core.models import S2Result, S3Result, S4Result, S5Result
from guardian.core.plugins import Registry
from guardian.core.workspace import Run


def default_model(cfg: dict[str, Any]) -> tuple[Model | None, str]:
    """Return the configured client (behind the replay cache when on), or (None, why) without a key."""
    try:
        client = llm.client(cfg)
    except llm.LlmError as e:
        return None, f"agents not run: {e}"
    if cfg["agents"]["replay_cache"]:
        return recorder.Replay(client, client.provider, client.model), ""
    return client, ""


def investigate(
    run: Run, cfg: dict[str, Any], registry: Registry, model: Model | None, why_not: str = ""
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
        if model is None:
            res.notes.append(why_not or "agents not run: no model configured")
        else:
            ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")
            env = Env(ctx, registry, model, agents, time.monotonic() + float(agents["budget_s"]))
            res.opinions = orchestrator.investigate(env, s2, s3, s4)
            res.status = "ok"
    except Exception as e:  # noqa: BLE001 - R11: the pipeline finishes with the same scores
        res.status = "failed"
        res.notes.append(f"agent stage failed: {type(e).__name__}: {e}")
    calls = [r for o in res.opinions for r in o.calls()]
    res.counts.update({f"calls_{k}": v for k, v in sorted(Counter(r.status for r in calls).items())})
    res.counts["calls"] = sum(1 for r in calls if r.status != "not_run")
    res.counts.update(
        {f"outcome_{k}": v for k, v in sorted(Counter(o.outcome for o in res.opinions).items())}
    )
    run.write_step("s5", res)
    pipeline.record_status(run, "s5", res.status)
    return res
