"""Stage checks after each step on every fixture (testing.md): s1."""

import json
from pathlib import Path

import pytest

from guardian.core import config, plugins
from guardian.core.models import S1Result
from guardian.steps import s1_intake
from tests.fixtures import build


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Run s1 on every fixture once; return fixture name to run folder."""
    base = tmp_path_factory.mktemp("inv")
    out = {}
    for name in build.NAMES:
        repo = build.build(name, base / "fixtures" / name)
        run, _ = s1_intake.intake(
            str(repo),
            consent_by="Tester",
            cfg=config.load(),
            runs_dir=base / "runs",
            registry=plugins.discover(),
        )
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
