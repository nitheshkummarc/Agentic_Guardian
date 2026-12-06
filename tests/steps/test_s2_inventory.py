"""s2 inventory: Syft SBOM parsed into components and edges; tested on real recorded Syft 1.57.2 output."""

import json
from pathlib import Path

import pytest

from guardian.core import binaries, config, evidence, plugins, workspace
from guardian.core.models import S2Result
from guardian.steps import s1_intake, s2_inventory
from tests.fixtures import build

SYFT = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "tool-output"
    / f"syft-{binaries.load_lock()['syft'].version}"
)


def _parse(name: str) -> s2_inventory.Parsed:
    """Parse the recorded Syft native JSON of one fixture."""
    return s2_inventory.parse_syft(
        json.loads((SYFT / f"{name}.syft.json").read_text(encoding="utf-8")), "E0001"
    )


@pytest.mark.parametrize("name", [n for n in build.NAMES if n != "python-pyproject-app"])
def test_components_match_known_answers(name: str) -> None:
    """Every expected component and root is parsed with its exact purl, and nothing extra."""
    exp = build.expected(name)
    got = {c.purl for c in _parse(name).components}
    want = {c["purl"] for c in exp.get("components", [])} | {r["purl"] for r in exp.get("roots", [])}
    assert got == want


def test_pyproject_gap_is_visible() -> None:
    """Syft reads no PEP 621 dependencies: the parsed inventory is empty, never guessed."""
    assert _parse("python-pyproject-app").components == []


def test_duplicates_merge_by_purl() -> None:
    """A name@version Syft lists once per nested path becomes one component with every location."""
    doc = json.loads((SYFT / "npm-app.syft.json").read_text(encoding="utf-8"))
    lodash = next(a for a in doc["artifacts"] if a["name"] == "lodash")
    twin = {**lodash, "id": "twin", "locations": [{"path": "/sub/package-lock.json"}]}
    doc["artifacts"].append(twin)
    parsed = s2_inventory.parse_syft(doc, "E0001")
    same = [c for c in parsed.components if c.name == "lodash"]
    assert len(same) == 1
    assert same[0].locations == ["package-lock.json", "sub/package-lock.json"]
    assert parsed.counts["syft_artifacts"] == len(doc["artifacts"])
    assert parsed.counts["components"] == len(doc["artifacts"]) - 1


def test_edges_match_known_answers() -> None:
    """Syft's dependency-of edges become dependent -> dependency between known purls (npm-app)."""
    got = {(e.src, e.dst) for e in _parse("npm-app").edges}
    want = {(e["from"], e["to"]) for e in build.expected("npm-app")["edges"]}
    # Syft has no dev root edge (SAFETY.md); every other expected edge is present and nothing else.
    assert got == want - {("pkg:npm/npm-app@1.0.0", "pkg:npm/is-number@7.0.0")}


def test_unknown_stays_unknown() -> None:
    """Without a plugin, direct and dev are None for every component (design rule 3)."""
    for name in ("npm-app", "maven-app", "go-app"):
        assert all(c.direct is None and c.dev is None for c in _parse(name).components)


def test_every_component_cites_the_syft_evidence() -> None:
    """Each component cites the evidence id of the raw Syft file it came from."""
    assert all(c.evidence == ["E0001"] for c in _parse("mixed-app").components)


def test_artifact_without_purl_is_counted_not_kept() -> None:
    """An artifact with no purl is not a component; it is counted so the report can show it."""
    doc = json.loads((SYFT / "go-app.syft.json").read_text(encoding="utf-8"))
    doc["artifacts"].append(
        {
            "id": "x",
            "name": "blob",
            "version": "",
            "type": "binary",
            "purl": "",
            "locations": [{"path": "/bin/blob"}],
        }
    )
    parsed = s2_inventory.parse_syft(doc, "E0001")
    assert parsed.counts["no_purl"] == 1
    assert "blob" not in {c.name for c in parsed.components}


def test_cdx_file_components_are_counted_and_filtered() -> None:
    """CycloneDX file components (no purl) are counted and never become components."""
    cdx = json.loads((SYFT / "npm-app.cdx.json").read_text(encoding="utf-8"))
    counts = s2_inventory.cdx_counts(cdx)
    # syft 1.57.2 npm-app.cdx.json: root, 6 lockfile packages, package-lock.json as a file component.
    assert counts == {"cdx_components": 8, "cdx_file_components": 1}


def test_s2_on_a_fixture_writes_raw_once_and_evidence(tmp_path: Path) -> None:
    """s2 writes raw/syft.json and raw/sbom.cdx.json once, their hashes as evidence, and steps/s2.json."""
    repo = build.build("npm-app", tmp_path / "npm-app")
    run, s1 = s1_intake.intake(
        str(repo),
        consent_by="Tester",
        cfg=config.load(),
        runs_dir=tmp_path / "runs",
        registry=plugins.Registry(),
    )
    res = s2_inventory.inventory(run, config.load(), plugins.Registry())
    assert res.status == "ok"
    assert run.read_step("s2", S2Result) == res
    store = evidence.Store(run.root / "evidence.jsonl")
    for name in ("syft.json", "sbom.cdx.json"):
        rec = store.get(res.raw[name])
        assert rec["data"]["sha256"] == evidence.sha256(run.raw_path(name))
    with pytest.raises(FileExistsError):
        run.write_raw("syft.json", b"{}")
    assert json.loads((run.root / "run.json").read_text())["steps"] == {"s1": "ok", "s2": "ok"}
    assert s1.status == "ok"


def test_s2_not_run_when_s1_failed(tmp_path: Path) -> None:
    """If s1 failed there is no snapshot to inventory: s2 is not_run, never ok with nothing."""
    run = workspace.new_run(tmp_path / "runs")
    run.write_step(
        "s1",
        s1_intake.S1Result.model_validate(
            {
                "status": "failed",
                "source": {"kind": "folder", "location": "x"},
                "consent": {"by": "T", "target": "x", "at": "2026-01-01T00:00:00Z"},
                "snapshot": None,
            }
        ),
    )
    res = s2_inventory.inventory(run, config.load(), plugins.Registry())
    assert res.status == "not_run" and res.components == []


def test_failing_plugin_inventory_is_isolated(tmp_path: Path) -> None:
    """A plugin whose inventory hook raises is recorded; Syft's components are kept (design rule 5)."""
    root = tmp_path / "packages"
    (root / "toy").mkdir(parents=True)
    (root / "toy" / "__init__.py").write_text(
        "from guardian.core.base import PackageType\n\n\nclass Toy(PackageType):\n"
        '    """Toy."""\n\n    name = "toy"\n    purl_types = ("npm",)\n    manifests = ("package.json",)\n\n'
        "    def inventory(self, ctx, components):\n"
        '        """Fail."""\n        raise RuntimeError("bad")\n\n\n'
        "PLUGIN = Toy()\n",
        encoding="utf-8",
    )
    reg = plugins.discover(root)
    repo = build.build("npm-app", tmp_path / "npm-app")
    run, _ = s1_intake.intake(
        str(repo), consent_by="Tester", cfg=config.load(), runs_dir=tmp_path / "runs", registry=reg
    )
    res = s2_inventory.inventory(run, config.load(), reg)
    assert res.status == "ok"
    assert [(e.plugin, e.hook) for e in res.plugin_errors] == [("toy", "inventory")]
    assert "pkg:npm/lodash@4.17.4" in {c.purl for c in res.components}


def test_subpath_keeps_actions_apart() -> None:
    """Actions in one repo differ by purl subpath and stay separate components (B-016)."""
    doc = {
        "artifacts": [
            {
                "id": "a",
                "name": "github/codeql-action/analyze",
                "version": "v1",
                "type": "github-action",
                "purl": "pkg:github/github/codeql-action@v1#analyze",
                "locations": [{"path": "/.github/workflows/c.yml"}],
            },
            {
                "id": "b",
                "name": "github/codeql-action/init",
                "version": "v1",
                "type": "github-action",
                "purl": "pkg:github/github/codeql-action@v1#init",
                "locations": [{"path": "/.github/workflows/c.yml"}],
            },
        ]
    }
    names = sorted(c.name for c in s2_inventory.parse_syft(doc, "E0001").components)
    assert names == ["github/codeql-action/analyze", "github/codeql-action/init"]
