"""Agents advise, code decides (R8): scores are identical with agents on, off and failing."""

import ast
import json
from pathlib import Path

import pytest

from guardian.core import config, plugins, workspace
from guardian.core.llm import Message, Reply
from guardian.core.models import Report, S4Result
from guardian.steps import s5_investigate, s8_report
from tests.agents.conftest import Scripted, final
from tests.steps.test_s8_report import make_run

CFG = config.load()
# Allowed readers of agent output: agents, s5, the sequence running s5, report and run API (display), CLI.
READERS = {"steps/s5_investigate.py", "steps/sequence.py", "core/report.py", "api/routes_runs.py", "cli.py"}


def _readers() -> list[str]:
    """Return guardian modules outside READERS and agents/ that import guardian.agents or name step s5."""
    root = workspace.ROOT / "guardian"
    bad = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if rel in READERS or rel.startswith("agents/"):
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("guardian.agents"):
                bad.append(f"{rel}:{node.lineno} imports {node.module}")
            elif isinstance(node, ast.Import) and any(
                a.name.startswith("guardian.agents") for a in node.names
            ):
                bad.append(f"{rel}:{node.lineno} imports guardian.agents")
            elif isinstance(node, ast.Constant) and node.value in ("s5", "s5.json", "S5Result"):
                bad.append(f"{rel}:{node.lineno} names {node.value!r}")
    return bad


def test_no_scoring_planning_or_verdict_code_reads_agent_output() -> None:
    """Only the agents, the s5 step, the report and the CLI touch agent output (module boundary)."""
    assert _readers() == []


def _agreeing(messages: list[Message], _n: int) -> Reply:
    """Answer 'yes' citing the first evidence id the task lists."""
    doc = messages[1].content.split("\n", 1)[1].rsplit("\n", 1)[0]
    eid = next(iter(json.loads(doc)["evidence"]))
    return final({"affected": "yes", "claims": [{"text": "used", "evidence": [eid]}]})


def _failing(_m: list[Message], _n: int) -> Reply:
    """Fail every request."""
    raise RuntimeError("provider down")


@pytest.mark.parametrize("mode", ["on", "off", "failing"])
def test_scores_identical_with_agents_on_off_and_failing(tmp_path: Path, mode: str) -> None:
    """s4.json is byte-identical after s5 runs, and the report's scores equal s4's, in every agent mode."""
    run = make_run(tmp_path, "npm-app")
    (run.root / "src").mkdir()
    before = (run.root / "steps" / "s4.json").read_bytes()
    model = {"on": Scripted(_agreeing), "off": None, "failing": Scripted(_failing)}[mode]
    s5 = s5_investigate.investigate(run, CFG, plugins.Registry(), model, "agents not run: no key")
    s8_report.report(run)
    assert (run.root / "steps" / "s4.json").read_bytes() == before
    s4 = run.read_step("s4", S4Result)
    report = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    assert {f.vuln.id: f.priority.score for f in report.findings if f.priority} == {
        p.finding: p.score for p in s4.priorities
    }
    expected_status = {"on": "ok", "off": "not_run", "failing": "ok"}[mode]
    assert s5.status == expected_status
    if mode == "failing":
        assert s5.opinions and all(o.triage.status == "failed" for o in s5.opinions)
