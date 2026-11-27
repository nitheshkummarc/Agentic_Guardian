"""s4 prioritise, kind secret: severity map, exploitability prior, exposure by place, fix (D60)."""

import tomllib
from typing import Any

import pytest

from guardian.core import config, workspace
from guardian.core.models import Secret
from guardian.steps import s4_prioritise
from tests.steps.test_s4_prioritise import factor

CFG = config.load()
KIND = CFG["score"]["kinds"]["secret"]
SEVERITY_MAP = tomllib.loads(
    (workspace.ROOT / "guardian" / "rules" / "secret_severity.toml").read_text("utf-8")
)


def secret(**over: Any) -> Secret:
    """Return a Gitleaks AWS key at HEAD in app code."""
    base: dict[str, Any] = dict(
        id="K0001",
        rule="aws-access-token",
        tool="gitleaks",
        description="AWS",
        file="app/settings.py",
        line=3,
        commit="abc",
        date=None,
        at_head=True,
        test_or_docs=False,
        prefix="AKIA",
        fingerprint="abc:app/settings.py:aws-access-token:3",
        entropy=3.5,
        tags=[],
        evidence=["E0005"],
    )
    return Secret(**{**base, **over})


def test_formula_uses_the_secret_weights_and_no_reachability() -> None:
    """Secret score = 40 severity + 20 exploitability + 30 exposure + 10 fix; no reachability factor."""
    p = s4_prioritise.score_secret(secret(), cfg=CFG)
    assert {f.name: f.weight for f in p.factors} == KIND["weights"] and p.kind == "secret"
    assert p.score == round(sum(f.weight * f.value for f in p.factors), 1) and p.finding == "K0001"


def test_severity_comes_from_the_map_graded_heuristic() -> None:
    """Severity is the map's label for the rule at its configured value, graded heuristic."""
    f = factor(s4_prioritise.score_secret(secret(), cfg=CFG), "severity")
    label = SEVERITY_MAP["rules"]["aws-access-token"]
    assert (f.value, f.grade) == (KIND["label_severity"][label], "heuristic") and label in f.basis


def test_rule_missing_from_the_map_defaults_to_medium() -> None:
    """A rule the map does not list takes the map's default (medium) and says so."""
    f = factor(s4_prioritise.score_secret(secret(rule="some-new-rule"), cfg=CFG), "severity")
    assert SEVERITY_MAP["default"] == "medium"
    assert f.value == KIND["label_severity"]["medium"] and "default" in f.basis


def test_exploitability_is_the_prior_graded_unknown() -> None:
    """D60: exploitability is the prior (may be active, not verified), graded unknown, lowering confidence."""
    p = s4_prioritise.score_secret(secret(), cfg=CFG)
    f = factor(p, "exploitability")
    assert (f.value, f.grade) == (KIND["priors"]["exploitability"], "unknown") and "not verified" in f.basis
    assert p.confidence == 100 - KIND["weights"]["exploitability"]


@pytest.mark.parametrize(
    ("over", "key"),
    [
        ({}, "head"),
        ({"at_head": False}, "history_only"),
        ({"test_or_docs": True}, "test_or_docs"),
        ({"at_head": False, "test_or_docs": True}, "test_or_docs"),
    ],
)
def test_exposure_by_where_the_secret_is(over: dict[str, Any], key: str) -> None:
    """Exposure: HEAD 1.0, history only 0.6, test or docs path 0.2 (the lowest wins), graded verified."""
    f = factor(s4_prioritise.score_secret(secret(**over), cfg=CFG), "exposure")
    assert (f.value, f.grade) == (KIND["exposure"][key], "verified")


def test_fix_availability_is_rotation() -> None:
    """D60: fix availability 1.0, heuristic: rotate and remove, manual plan."""
    f = factor(s4_prioritise.score_secret(secret(), cfg=CFG), "fix_availability")
    assert (f.value, f.grade) == (1.0, "heuristic") and "rotate" in f.basis


def test_secret_priority_cites_the_secret_evidence() -> None:
    """Severity and exposure cite the secret's own evidence ids."""
    p = s4_prioritise.score_secret(secret(), cfg=CFG)
    assert factor(p, "exposure").evidence == ["E0005"] and p.kev is None and p.confirmed is True


def test_every_mapped_label_is_known() -> None:
    """Every label in rules/secret_severity.toml is a configured severity label."""
    assert set(SEVERITY_MAP["rules"].values()) | {SEVERITY_MAP["default"]} <= set(KIND["label_severity"])


def test_s4_step_scores_every_secret_with_the_vulns(tmp_path: Any) -> None:
    """prioritise() gives every s3 secret one priority (K ids) beside the vulns, and counts them."""
    from datetime import date

    from guardian.core.models import S2Result, S3Result, S4Result
    from tests.core.test_intel import FakeFeeds

    run = workspace.new_run(tmp_path / "runs")
    run.write_step("s2", S2Result(status="ok"))
    run.write_step("s3", S3Result(status="ok", secrets=[secret(), secret(id="K0002", at_head=False, line=9)]))
    res = s4_prioritise.prioritise(
        run, CFG, today=date(2026, 11, 27), transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
    )
    assert sorted(p.finding for p in res.priorities) == ["K0001", "K0002"]
    assert all(p.kind == "secret" for p in res.priorities)
    assert res.counts["secrets"] == 2 and run.read_step("s4", S4Result) == res
