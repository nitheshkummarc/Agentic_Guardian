"""Python v1 scope: pyproject.toml and Pipfile projects inventory, scan, get manual plans, v1 reason."""

from pathlib import Path

import pytest

from guardian.core.context import Ctx
from guardian.core.models import PlansResult, S2Result, S3Result
from guardian.packages.python import remedy
from guardian.steps import s3_risks, s5_plans
from tests.fixtures import build
from tests.packages.python.test_python import CFG, REAL, fixture_ctx, repo_ctx
from tests.steps.test_plugin_steps import no_leaks

PIPFILE = '[packages]\nurllib3 = "==1.24.1"\n\n[dev-packages]\nclick = "*"\n'


def _plan(ctx: Ctx) -> PlansResult:
    """Run s3 (real scanners on the pinned snapshot) and s5 plans with the real plugins."""
    s3 = s3_risks.risks(ctx.run, no_leaks(), registry=REAL)
    assert s3.status == "ok", s3.notes
    return s5_plans.plans(ctx.run, CFG, REAL)


@pytest.mark.parametrize(
    ("project", "purl", "expected"),
    [
        ("python-pyproject-app", "pkg:pypi/jinja2@2.10", "python-pyproject-app"),
        ("pipfile", "pkg:pypi/urllib3@1.24.1", "python-app"),
    ],
)
def test_v1_formats_inventory_scan_and_get_manual_plans(
    tmp_path: Path, project: str, purl: str, expected: str
) -> None:
    """Pin inventoried, its expected advisories found by the purl scan, its plan manual with the v1 reason."""
    ctx = fixture_ctx(tmp_path, project) if project != "pipfile" else repo_ctx(tmp_path, {"Pipfile": PIPFILE})
    s2 = ctx.run.read_step("s2", S2Result)
    assert s2.status == "ok" and purl in {c.purl for c in s2.components}
    res = _plan(ctx)
    want = {v["id"] for v in build.expected(expected)["vulns"] if v["purl"] == purl}
    (plan,) = [p for p in res.plans if p.package and purl.startswith(f"pkg:pypi/{p.package}@")]
    s3 = ctx.run.read_step("s3", S3Result)
    found = {v.advisory for v in s3.vulns if v.purl == purl}
    assert found == want and all(v.found_by == [s3_risks.GRYPE_PURLS] for v in s3.vulns if v.purl == purl)
    assert (plan.kind, plan.reason, plan.edits) == ("manual", remedy.V1_FORMAT, [])
    assert plan.to_version is not None and plan.notes
