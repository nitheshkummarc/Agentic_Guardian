"""Orchestrator rules with a scripted model: who runs (R1), worst case (budget), disputes shown (R9)."""

import time
from pathlib import Path

from guardian.agents import orchestrator
from guardian.agents.harness import Env
from guardian.core import config, evidence, plugins
from guardian.core.context import Ctx
from guardian.core.llm import Message, Reply
from guardian.core.models import S2Result, S3Result, S4Result
from guardian.core.workspace import Run
from tests.agents.conftest import Scripted, final, task_doc
from tests.steps.test_s8_report import make_run

CFG = config.load()


def env_for(run: Run, model: Scripted, **agents: object) -> Env:
    """An Env on a fixture run with optional [agents] overrides."""
    limits = {**CFG["agents"], **agents}
    (run.root / "src").mkdir(exist_ok=True)
    ctx = Ctx(run, CFG, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")
    return Env(ctx, plugins.Registry(), model, limits, time.monotonic() + 60)


def steps(run: Run) -> tuple[S2Result, S3Result, S4Result]:
    """Read s2, s3 and s4."""
    return run.read_step("s2", S2Result), run.read_step("s3", S3Result), run.read_step("s4", S4Result)


def by_agent(answers: dict[str, dict[str, object]]) -> Scripted:
    """A model answering per agent, told apart by its system prompt and the rebuttal input."""

    def answer(messages: list[Message], _n: int) -> Reply:
        """Pick the answer for this agent; cite the first evidence id in the task."""
        system, user = messages[0].content, messages[1].content
        eid = next(iter(task_doc(user)["evidence"]))
        key = (
            "challenger"
            if "You are the Challenger" in system
            else "rebuttal"
            if "your_triage" in user
            else "triage"
        )
        doc = {**answers[key], "claims": [{"text": f"{key} reason", "evidence": [eid]}]}
        return final(doc)

    return Scripted(answer)


def test_secret_and_signal_findings_get_zero_agent_calls(tmp_path: Path) -> None:
    """Secret and signal priorities above every vulnerability are never given to an agent (R1)."""
    run = make_run(tmp_path, "npm-app")
    s2, s3, s4 = steps(run)
    top = s4.priorities[0]
    s4.priorities[:0] = [
        top.model_copy(update={"finding": "K0001", "kind": "secret", "score": 99.0}),
        top.model_copy(update={"finding": "S0001", "kind": "signal", "score": 98.0}),
    ]
    model = by_agent({"triage": {"affected": "yes"}})
    opinions = orchestrator.investigate(env_for(run, model), s2, s3, s4)
    assert opinions and all(o.finding.startswith("V") for o in opinions)
    asked = [task_doc(r.messages[1].content)["task"]["finding"] for r in model.requests]
    assert not {"K0001", "S0001"} & set(asked)
    assert {p.finding for p in orchestrator.select(s4, {**CFG["agents"], "triage_top_n": 99})} <= {
        v.id for v in s3.vulns
    }


def test_calls_never_exceed_the_worst_case(tmp_path: Path) -> None:
    """Every finding 'no' (all challenged) and every challenge 'disagree' stays within the worst case."""
    run = make_run(tmp_path, "npm-app")
    s2, s3, s4 = steps(run)
    model = by_agent(
        {"triage": {"affected": "no"}, "challenger": {"verdict": "disagree"}, "rebuttal": {"affected": "no"}}
    )
    agents = {"triage_top_n": 4, "challenge_max": 3, "inspect_max": 0, "review_max": 0}
    orchestrator.investigate(env_for(run, model, **agents), s2, s3, s4)
    assert len(model.requests) == orchestrator.worst_case({**CFG["agents"], **agents}) == 4 + 3 + 3


def test_disagreement_is_shown_and_never_settled_by_a_model(tmp_path: Path) -> None:
    """Triage 'no', challenger 'disagree': one rebuttal, outcome disputed with both views, no fourth call."""
    run = make_run(tmp_path, "npm-app")
    s2, s3, s4 = steps(run)
    model = by_agent(
        {"triage": {"affected": "no"}, "challenger": {"verdict": "disagree"}, "rebuttal": {"affected": "no"}}
    )
    opinions = orchestrator.investigate(env_for(run, model, triage_top_n=1), s2, s3, s4)
    (o,) = opinions
    assert o.outcome == "disputed" and o.label.startswith("disputed:")
    assert o.triage.data and o.challenge and o.challenge.data and o.rebuttal and o.rebuttal.data
    assert len(model.requests) == 3
    raw = run.root / "raw" / "agents" / o.finding
    assert sorted(p.name for p in raw.iterdir()) == [
        "challenger.json",
        "triage_analyst.json",
        "triage_analyst_rebuttal.json",
    ]


def test_no_that_survives_the_challenger_is_likely_not_affected(tmp_path: Path) -> None:
    """Triage 'no' with an agreeing challenger is labelled 'likely not affected (AI)'; no rebuttal."""
    run = make_run(tmp_path, "npm-app")
    s2, s3, s4 = steps(run)
    model = by_agent({"triage": {"affected": "no"}, "challenger": {"verdict": "agree"}})
    (o,) = orchestrator.investigate(env_for(run, model, triage_top_n=1), s2, s3, s4)
    assert (o.outcome, o.label, o.rebuttal) == ("agreed", "likely not affected (AI)", None)


def test_challenger_rule_takes_kev_and_high_scores_only(tmp_path: Path) -> None:
    """A 'yes' is challenged when KEV-listed or at challenge_min_score; otherwise not."""
    run = make_run(tmp_path, "npm-app")
    s2, s3, s4 = steps(run)
    s4.priorities[1] = s4.priorities[1].model_copy(update={"kev": True})
    model = by_agent({"triage": {"affected": "yes"}, "challenger": {"verdict": "agree"}})
    floor = s4.priorities[0].score
    opinions = orchestrator.investigate(
        env_for(run, model, triage_top_n=3, challenge_min_score=floor), s2, s3, s4
    )
    assert [o.challenge is not None for o in opinions] == [True, True, s4.priorities[2].score >= floor]
