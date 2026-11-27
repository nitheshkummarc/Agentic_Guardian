"""Planted fake secrets (files, commit messages, history) are in no file Guardian writes (Task 2b)."""

from datetime import date
from pathlib import Path

import pytest

from guardian.core import config, plugins
from guardian.steps import s1_intake, s2_inventory, s3_risks, s4_prioritise, s8_report
from tests.core.test_intel import FakeFeeds
from tests.fixtures import build

# The analysed copies themselves (DESIGN.md Task 2b, D60 answers): everything else is Guardian's output.
ANALYSED = {"src", "base"}


@pytest.mark.parametrize("name", ["planted-secrets", "hostile-config"])
def test_planted_values_are_absent_from_every_written_file(tmp_path: Path, name: str) -> None:
    """After s1, s2, s3, s4 and s8, no planted value (or its first 12 characters) is in any written file."""
    repo = build.build(name, tmp_path / "fixtures" / name)
    cfg = config.load()
    cfg["scanners"]["db_max_age_days"] = 36500
    reg = plugins.discover()
    run, _ = s1_intake.intake(
        str(repo), consent_by="Tester", cfg=cfg, runs_dir=tmp_path / "runs", registry=reg
    )
    s2_inventory.inventory(run, cfg, reg)
    s3 = s3_risks.risks(run, cfg)
    s4_prioritise.prioritise(
        run, cfg, today=date(2026, 11, 27), transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
    )
    s8_report.report(run)
    assert s3.secrets, "the scan must find the planted secrets for this test to mean anything"
    values = [v for v in build.fake_secrets().values()]
    written = [
        p for p in run.root.rglob("*") if p.is_file() and p.relative_to(run.root).parts[0] not in ANALYSED
    ]
    assert any(p.name == "gitleaks.json" for p in written) and any(p.name == "report.html" for p in written)
    # Whole value, its first 12 characters (more than any vendor prefix), and each body line of a PEM key.
    needles = {n.encode() for v in values for n in (v, v[:12], *v.splitlines()[1:-1])}
    for path in written:
        data = path.read_bytes()
        for needle in needles:
            assert needle not in data, f"planted value in {path.relative_to(run.root)}"
