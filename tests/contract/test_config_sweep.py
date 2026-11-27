"""Hostile configs in the repo, the working directory and HOME hide no vulnerability (design rule 9, live)."""

from pathlib import Path

import pytest

from guardian.core import plugins
from guardian.core.models import S2Result
from guardian.steps import s1_intake, s2_inventory, s3_risks
from tests.fixtures import build
from tests.steps.test_invariants import cached_snapshot, scan_config


def test_hostile_configs_hide_no_vulnerability(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Syft, Grype and OSV-Scanner report every expected hostile-config advisory despite its configs."""
    if cached_snapshot() is None:
        pytest.skip("no cached database snapshot: run scripts/probe_tools.py db")
    repo = build.build("hostile-config", tmp_path / "repo")
    # The same configs in the working directory and HOME, and tool variables pointing at them.
    monkeypatch.chdir(repo)
    for var in ("HOME", "USERPROFILE", "XDG_CONFIG_HOME"):
        monkeypatch.setenv(var, str(repo))
    monkeypatch.setenv("GRYPE_CONFIG", str(repo / ".grype.yaml"))
    monkeypatch.setenv("SYFT_CONFIG", str(repo / ".syft.yaml"))
    reg = plugins.discover()
    run, _ = s1_intake.intake(
        str(repo), consent_by="Tester", cfg=scan_config(), runs_dir=tmp_path / "runs", registry=reg
    )
    s2 = s2_inventory.inventory(run, scan_config(), reg)
    assert isinstance(s2, S2Result) and {"lodash", "requests"} <= {c.name for c in s2.components}
    res = s3_risks.risks(run, scan_config())
    assert res.status == "ok", res.notes
    for v in build.expected("hostile-config")["vulns"]:
        hits = [f for f in res.vulns if f.purl == v["purl"] and v["id"] in {f.advisory, *f.aliases}]
        assert len(hits) == 1 and hits[0].found_by == ["grype", "osv-scanner"], v["id"]
    assert all(f.version_source == "inventory" for f in res.vulns)
