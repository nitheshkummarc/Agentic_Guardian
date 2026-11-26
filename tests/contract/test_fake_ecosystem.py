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
