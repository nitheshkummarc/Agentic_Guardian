"""A made-up ecosystem works with no change outside its own folder (DESIGN.md sections 6 and 11)."""

import shutil
from pathlib import Path

from guardian.core import config, plugins
from tests.fixtures import build

from .test_plugin_runs import run_steps

PLUGIN_SRC = Path(__file__).resolve().parents[1] / "fixtures" / "plugins" / "toyeco"


def test_fake_ecosystem_is_routed_and_inventoried(tmp_path: Path) -> None:
    """Dropping the toyeco folder in: s1 routes its files to it, s2 keeps the components it adds."""
    packages = tmp_path / "packages"
    shutil.copytree(PLUGIN_SRC, packages / "toyeco")
    reg = plugins.discover(packages)
    assert list(reg.plugins) == ["toyeco"] and reg.errors == []
    repo = build.build("toy-app", tmp_path / "toy-app")
    s1, s2 = run_steps(repo, reg, tmp_path, config.load())
    assert {(m.path, m.plugin) for m in s1.manifests} == {("toy.json", "toyeco"), ("toy.lock", "toyeco")}
    assert s2.status == "ok" and s2.plugin_errors == []
    assert {c.purl for c in s2.components} == {"pkg:toy/alpha@1.0.0", "pkg:toy/beta@2.1.0"}
    assert [g.path for g in s2.gaps] == ["toy.json"]


def test_without_the_folder_the_files_are_not_claimed(tmp_path: Path) -> None:
    """The same repo with no plugin: nothing routed, no components invented, the run still finishes."""
    repo = build.build("toy-app", tmp_path / "toy-app")
    s1, s2 = run_steps(repo, plugins.Registry(), tmp_path, config.load())
    assert s1.manifests == [] and s2.components == [] and s2.status == "ok"


def test_fake_ecosystem_without_archive_hooks_gets_an_inspection_task(tmp_path: Path) -> None:
    """toyeco has no archive_ref or base_version: the Inspector task says why; nothing is fetched (D75)."""
    import time

    from guardian.agents import packages
    from guardian.agents.harness import Env
    from guardian.core import evidence, workspace
    from guardian.core.context import Ctx
    from guardian.core.models import Priority, Signal

    shutil.copytree(PLUGIN_SRC, tmp_path / "packages" / "toyeco")
    reg = plugins.discover(tmp_path / "packages")
    run = workspace.new_run(tmp_path / "runs")
    cfg = config.load()
    ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), run.root / "src", tmp_path / "fetch")
    env = Env(ctx, reg, None, cfg["agents"], time.monotonic() + 60)
    sig = Signal(
        id="S0001", rule="toy-rule", title="t", file="toy.lock", line=1, detail="d", target="package",
        pattern="attack_pattern", severity=0.5, evidence=[], purl="pkg:toy/alpha@1.0.0", dev=False,
    )  # fmt: skip
    prio = Priority(
        finding="S0001", kind="signal", score=50.0, raw_score=50.0, band="medium", confidence=100,
        confirmed=True, kev=None, overrides=[], factors=[],
    )  # fmt: skip
    task, base, why = packages.inspection_task(env, prio, [sig])
    assert (base, why) == (None, "no base version: this package type cannot name one")
    assert task.inputs["fetched"] == ["alpha@1.0.0 not fetched: this package type has no registry archive"]
    assert not (run.root / "raw" / "fetched").exists()
