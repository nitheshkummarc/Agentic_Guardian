"""R14: agent output is shown as "AI opinion" with its evidence, dropped-claim and masked counts."""

from dataclasses import replace
from pathlib import Path

from guardian.core import config, plugins
from guardian.core.llm import Message, Reply
from guardian.steps import s5_investigate, s8_report
from tests.agents.conftest import Scripted, final, task_doc
from tests.steps.test_s8_report import make_run

CFG = config.load()


def test_report_labels_ai_output_with_evidence_and_counts(tmp_path: Path) -> None:
    """Each opinion shows its label, the cited evidence, dropped claims and the masked count as protection."""
    run = make_run(tmp_path, "npm-app")
    (run.root / "src").mkdir()

    def answer(messages: list[Message], _n: int) -> Reply:
        """Cite the finding's first evidence id once, plus one made-up id that the check drops."""
        eid = next(iter(task_doc(messages[1].content)["evidence"]))
        claims = [
            {"text": "matched by the scanner", "evidence": [eid]},
            {"text": "made up", "evidence": ["E9999"]},
        ]
        if "You are the Challenger" in messages[0].content:
            return final({"verdict": "agree", "claims": claims})
        return final({"affected": "yes", "impact": "prototype pollution", "claims": claims})

    s5 = s5_investigate.investigate(
        run, {**CFG, "agents": {**CFG["agents"], "triage_top_n": 2}}, plugins.Registry(), Scripted(answer)
    )
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert len(s5.opinions) == 2
    for o in s5.opinions:
        section = html.split(f'id="{o.finding}"', 1)[1].split("</section>", 1)[0]
        assert f"AI opinion: {o.label}" in section and "never changes the score" in section
        assert "1 claims dropped by the evidence check; 0 values masked before AI analysis." in section
        cited = o.triage.data["claims"][0]["evidence"][0] if o.triage.data else ""
        assert f"<li>{cited} " in section  # the cited evidence record is listed
    assert 'data-k="len.s5.opinions">2<' in html and "never used in a score" in html
    assert "AI opinion: AI opinion" not in html  # B-044


def test_report_without_agents_says_so(tmp_path: Path) -> None:
    """With no model, s5 is not_run, the report says no agent ran and gives the reason in the steps table."""
    run = make_run(tmp_path, "npm-app")
    s5_investigate.investigate(run, CFG, plugins.Registry(), None, "agents not run: GROQ_API_KEY is not set")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert "AI opinion: none. No agent ran in this run" in html and "GROQ_API_KEY is not set" in html


def test_report_flags_calls_the_fallback_answered(tmp_path: Path) -> None:
    """When a fallback model answered, the AI line says how many calls and which model, as a warning."""
    run = make_run(tmp_path, "npm-app")
    (run.root / "src").mkdir()

    def answer(messages: list[Message], _n: int) -> Reply:
        """Answer as if the fallback had served the request."""
        eid = next(iter(task_doc(messages[1].content)["evidence"]))
        doc = {"affected": "yes", "claims": [{"text": "x", "evidence": [eid]}]}
        if "You are the Challenger" in messages[0].content:
            doc = {"verdict": "agree", "claims": [{"text": "x", "evidence": [eid]}]}
        return replace(final(doc), answered_by="gemini free-model")

    cfg = {**CFG, "agents": {**CFG["agents"], "triage_top_n": 1}}
    s5_investigate.investigate(run, cfg, plugins.Registry(), Scripted(answer))
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert "answered in part by the fallback model (gemini free-model)" in html
