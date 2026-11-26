"""Every real plugin keeps the contract; any combination of plugins and a broken plugin still finish a run."""

import itertools
from pathlib import Path
from typing import Any

import pytest

from guardian.core import config, plugins
from guardian.core.models import S1Result, S2Result
from guardian.steps import s1_intake, s2_inventory
from tests.fixtures import build

REAL = plugins.discover()


def run_steps(repo: Path, reg: plugins.Registry, tmp: Path, cfg: dict[str, Any]) -> tuple[S1Result, S2Result]:
    """Run s1 and s2 on repo with reg; return both results."""
    run, s1 = s1_intake.intake(str(repo), consent_by="Tester", cfg=cfg, runs_dir=tmp / "runs", registry=reg)
    return s1, s2_inventory.inventory(run, cfg, reg)


def test_real_plugin_folders_load_cleanly() -> None:
    """Every folder in guardian/packages loads without error (test_every_package, load part)."""
    assert REAL.errors == []


@pytest.mark.parametrize(
    "name",
    sorted(REAL.plugins)
    or [
        pytest.param(
            None, marks=pytest.mark.skip(reason="no plugin folders yet (phase 1); npm arrives in phase 3")
        )
    ],
)
def test_every_package(name: str, tmp_path: Path) -> None:
    """Each plugin declares its contract fields and finishes every built step on its fixture."""
    plugin = REAL.plugins[name]
    assert plugin.purl_types and (plugin.manifests or plugin.lockfiles)
    repo = build.build(f"{name}-app", tmp_path / name)
    s1, s2 = run_steps(repo, REAL, tmp_path, config.load())
    assert s1.status == s2.status == "ok" and s2.plugin_errors == []


COMBOS = [c for n in range(len(REAL.plugins) + 1) for c in itertools.combinations(sorted(REAL.plugins), n)]


@pytest.mark.parametrize("combo", COMBOS, ids=lambda c: "+".join(c) or "none")
def test_combinations(combo: tuple[str, ...], tmp_path: Path) -> None:
    """Each subset of the real plugins (none included) finishes s1 and s2 on mixed-app."""
    reg = plugins.discover(enabled=list(combo) or ["<none>"])
    assert sorted(reg.plugins) == list(combo)
    repo = build.build("mixed-app", tmp_path / "mixed-app")
    s1, s2 = run_steps(repo, reg, tmp_path, config.load())
    assert s1.status == s2.status == "ok"


def test_broken_package(tmp_path: Path) -> None:
    """A plugin that fails to load and one whose hook raises are both reported; the run finishes (rule 5)."""
    packages = tmp_path / "packages"
    (packages / "brokenload").mkdir(parents=True)
    (packages / "brokenload" / "__init__.py").write_text(
        "raise ImportError('missing dependency')\n", encoding="utf-8"
    )
    (packages / "brokenhook").mkdir()
    (packages / "brokenhook" / "__init__.py").write_text(
        "from guardian.core.base import PackageType\n\n\n"
        "class Broken(PackageType):\n"
        '    """Raises in inventory."""\n\n'
        '    name = "brokenhook"\n    purl_types = ("npm",)\n    lockfiles = ("package-lock.json",)\n\n'
        "    def inventory(self, ctx, components):\n"
        '        """Fail."""\n'
        "        raise KeyError('bad lockfile')\n\n\n"
        "PLUGIN = Broken()\n",
        encoding="utf-8",
    )
    reg = plugins.discover(packages)
    repo = build.build("npm-app", tmp_path / "npm-app")
    s1, s2 = run_steps(repo, reg, tmp_path, config.load())
    assert [e.plugin for e in s1.plugin_errors] == ["brokenload"]
    assert [(e.plugin, e.hook) for e in s2.plugin_errors] == [("brokenhook", "inventory")]
    assert s1.status == s2.status == "ok"
    assert "pkg:npm/lodash@4.17.4" in {c.purl for c in s2.components}
