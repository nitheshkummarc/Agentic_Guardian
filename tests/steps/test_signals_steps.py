"""Signals through the steps: s3 finds them at HEAD, s4 scores them (kind signal), s8 shows them."""

import json
from datetime import date
from pathlib import Path
from typing import Any

from guardian.core import config, evidence, plugins
from guardian.core.models import S2Result, S3Result, S4Result, Signal
from guardian.steps import s1_intake, s3_risks, s4_prioritise, s8_report
from tests.core.test_intel import FakeFeeds
from tests.fixtures import build
from tests.steps.test_s4_prioritise import factor
from tests.steps.test_s8_report import Numbers, _finding_block, steps_value

CFG = config.load()
KIND = CFG["score"]["kinds"]["signal"]


def make_run(tmp_path: Path, name: str) -> Any:
    """Build a fixture and run s1 on it."""
    repo = build.build(name, tmp_path / "fixtures" / name)
    run, _ = s1_intake.intake(
        str(repo), consent_by="Tester", cfg=CFG, runs_dir=tmp_path / "runs", registry=plugins.discover()
    )
    return run


def signal(**over: Any) -> Signal:
    """Return an unpinned third-party action signal."""
    base: dict[str, Any] = dict(
        id="S0001",
        rule="ci-unpinned-action",
        title="third-party action not pinned to a commit SHA",
        file=".github/workflows/ci.yml",
        line=8,
        detail="example-org/deploy-action@v1",
        target="ci",
        pattern="hygiene",
        severity=0.4,  # guardian/rules/rules.toml ci-unpinned-action
        evidence=["E0009"],
    )
    return Signal(**{**base, **over})


def test_s3_finds_mixed_app_signals_with_evidence(tmp_path: Path) -> None:
    """mixed-app: the 4 rules/ signals of the planted 5 (the install command is the plugin's), cited."""
    run = make_run(tmp_path, "mixed-app")
    store = evidence.Store(run.root / "evidence.jsonl")
    signals, notes = s3_risks.signals(run, store)
    got = {(s.file, s.line) for s in signals}
    planted = {(s["file"], s["line"]) for s in build.expected("mixed-app")["signals"]}
    assert got == planted - {("Dockerfile", 5)}
    assert all(store.get(e)["kind"] == "signal_match" for s in signals for e in s.evidence)
    assert [s.id for s in signals] == [f"S{i:04d}" for i in range(1, len(signals) + 1)]


def test_s3_records_signals_and_counts(tmp_path: Path) -> None:
    """risks() puts signals in steps/s3.json with a count, leaks off and vulnerabilities not run."""
    run = make_run(tmp_path, "mixed-app")
    run.write_step("s2", S2Result(status="not_run"))
    cfg = json.loads(json.dumps(CFG))
    cfg["leaks"]["enabled"] = False
    res = s3_risks.risks(run, cfg)
    assert res.counts["signals"] == len(res.signals) == 4
    assert run.read_step("s3", S3Result).signals == res.signals


def test_signal_formula_and_factors() -> None:
    """Signal score = 35 severity + 25 exploitability + 15 reachability + 15 exposure + 10 fix (Task 3)."""
    p = s4_prioritise.score_signal(signal(), cfg=CFG)
    assert {f.name: f.weight for f in p.factors} == KIND["weights"] and p.kind == "signal"
    assert p.score == round(sum(f.weight * f.value for f in p.factors), 1)
    assert (factor(p, "severity").grade, factor(p, "exploitability").grade) == ("heuristic", "heuristic")
    assert factor(p, "exploitability").value == KIND["exploitability"]["hygiene"]
    assert (factor(p, "reachability").value, factor(p, "reachability").grade) == (1.0, "verified")
    assert (factor(p, "exposure").value, factor(p, "exposure").grade) == (KIND["exposure"]["ci"], "verified")
    assert factor(p, "fix_availability").value == 1.0 and p.confidence == 100


def test_container_signal_exposure_and_attack_pattern() -> None:
    """A Dockerfile attack-pattern signal: exposure container 0.6, exploitability attack_pattern 0.6."""
    p = s4_prioritise.score_signal(
        signal(rule="docker-curl-pipe-shell", target="container", pattern="attack_pattern"), cfg=CFG
    )
    assert factor(p, "exposure").value == KIND["exposure"]["container"]
    assert factor(p, "exploitability").value == KIND["exploitability"]["attack_pattern"]


def test_s4_scores_signals_beside_the_rest(tmp_path: Path) -> None:
    """prioritise() gives each s3 signal one priority and counts them."""
    run = make_run(tmp_path, "npm-app")
    run.write_step("s2", S2Result(status="ok"))
    run.write_step("s3", S3Result(status="ok", signals=[signal(), signal(id="S0002", line=9)]))
    res = s4_prioritise.prioritise(
        run, CFG, today=date(2026, 11, 27), transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
    )
    assert sorted(p.finding for p in res.priorities) == ["S0001", "S0002"] and res.counts["signals"] == 2
    assert run.read_step("s4", S4Result) == res


def test_report_shows_signals_with_numbers_equal_to_the_steps(tmp_path: Path) -> None:
    """s8: each signal shows rule, file, line and score; every keyed number equals steps/*.json."""
    run = make_run(tmp_path, "npm-app")
    run.write_step("s2", S2Result(status="ok"))
    store = evidence.Store(run.root / "evidence.jsonl")
    eid = store.add("signal_match", "src/.github/workflows/ci.yml", {"rule": "ci-unpinned-action"})
    run.write_step("s3", S3Result(status="ok", signals=[signal(evidence=[eid])]))
    s4_prioritise.prioritise(
        run, CFG, today=date(2026, 11, 27), transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
    )
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    block = _finding_block(html, "S0001")
    assert "ci-unpinned-action" in block and ".github/workflows/ci.yml" in block and "line 8" in block
    parser = Numbers()
    parser.feed(html)
    assert "f.S0001.score" in parser.found
    for key, text in parser.found.items():
        assert float(text) == steps_value(run.root, key), key
