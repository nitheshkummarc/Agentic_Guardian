"""Stage checks after each step on every fixture (testing.md): s1, s2."""

import json
from pathlib import Path

import pytest

from guardian.core import config, evidence, identity, plugins
from guardian.core.models import S1Result, S2Result
from guardian.steps import s1_intake, s2_inventory
from tests.fixtures import build


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Run s1 on every fixture once; return fixture name to run folder."""
    base = tmp_path_factory.mktemp("inv")
    out = {}
    for name in build.NAMES:
        repo = build.build(name, base / "fixtures" / name)
        reg = plugins.discover()
        run, _ = s1_intake.intake(
            str(repo), consent_by="Tester", cfg=config.load(), runs_dir=base / "runs", registry=reg
        )
        s2_inventory.inventory(run, config.load(), reg)
        out[name] = run.root
    return out


@pytest.mark.parametrize("name", build.NAMES)
def test_s1_invariants(runs: dict[str, Path], name: str) -> None:
    """s1: consent before any fetch; every routed manifest exists; nothing claimed twice; status ok."""
    root = runs[name]
    res = S1Result.model_validate_json((root / "steps" / "s1.json").read_text(encoding="utf-8"))
    events = [json.loads(line)["event"]["event"] for line in (root / "audit.jsonl").read_text().splitlines()]
    assert events.index("consent") < events.index("snapshot")
    assert res.status == "ok", res.notes
    for m in res.manifests:
        assert (root / "src" / m.path).is_file(), m.path
    assert not {m.path for m in res.manifests} & {c.path for c in res.conflicts}
    assert res.snapshot is not None and res.snapshot.history == "full"
    # Two paths: files walked by s1 equal git's own file list (.git itself never counted).
    assert res.files_seen == len(build._git(root / "src", "ls-files").splitlines())


@pytest.mark.parametrize("name", build.NAMES)
def test_s2_invariants(runs: dict[str, Path], name: str) -> None:
    """s2: no file components; edges only between known components; cited evidence exists; raw unchanged."""
    root = runs[name]
    res = S2Result.model_validate_json((root / "steps" / "s2.json").read_text(encoding="utf-8"))
    assert res.status == "ok", res.notes
    purls = {c.purl for c in res.components}
    assert len(purls) == len(res.components), "one component per purl"
    for c in res.components:
        assert identity.parse_purl(c.purl).type == c.type and c.type != "file"
    assert all(e.src in purls and e.dst in purls for e in res.edges)
    store = evidence.Store(root / "evidence.jsonl")
    for eid in {e for c in res.components for e in c.evidence} | set(res.raw.values()):
        store.get(eid)
    for name_, eid in res.raw.items():
        assert store.get(eid)["data"]["sha256"] == s2_inventory.sha256(root / "raw" / name_)
