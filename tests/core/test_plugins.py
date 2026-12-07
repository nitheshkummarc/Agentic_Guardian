"""Tests for core/base.py, plugins.py and pipeline.safe(): contract, discovery, routing, isolation."""

from pathlib import Path

import pytest

from guardian.core import base, pipeline, plugins

GOOD = '''
from guardian.core.base import PackageType


class Toy(PackageType):
    """Toy ecosystem for tests."""

    name = "{name}"
    purl_types = ("{name}",)
    manifests = ("{name}.json",)
    lockfiles = ("{name}.lock",)
    priority = {priority}


PLUGIN = Toy()
'''


def _plugin(root: Path, name: str, source: str) -> None:
    """Write packages/<name>/__init__.py under root."""
    (root / name).mkdir(parents=True)
    (root / name / "__init__.py").write_text(source, encoding="utf-8")


def test_no_plugin_folders_gives_empty_registry(tmp_path: Path) -> None:
    """An empty packages folder loads with no plugins and no errors."""
    reg = plugins.discover(tmp_path)
    assert reg.plugins == {} and reg.errors == []


def test_discovers_a_plugin_and_routes_its_files(tmp_path: Path) -> None:
    """A plugin folder is loaded; its manifest and lockfile patterns route files to it."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    reg = plugins.discover(tmp_path)
    assert list(reg.plugins) == ["toy"]
    assert reg.route("app/toy.json") == ("toy", "manifest")
    assert reg.route("toy.lock") == ("toy", "lockfile")
    assert reg.route("other.txt") is None


def test_broken_plugin_is_reported_and_others_load(tmp_path: Path) -> None:
    """A plugin that fails to import is recorded as an error; the rest still load (design rule 5)."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    _plugin(tmp_path, "broken", "raise RuntimeError('boom')\n")
    reg = plugins.discover(tmp_path)
    assert list(reg.plugins) == ["toy"]
    assert [(e.plugin, "boom" in e.error) for e in reg.errors] == [("broken", True)]


@pytest.mark.parametrize(
    "source",
    [
        "PLUGIN = object()\n",
        GOOD.format(name="toy", priority=10).replace('purl_types = ("toy",)', "purl_types = ()"),
        GOOD.format(name="other", priority=10),
    ],
)
def test_contract_violations_are_reported(tmp_path: Path, source: str) -> None:
    """A PLUGIN that is not a PackageType, lacks purl types, or names another folder is refused."""
    _plugin(tmp_path, "toy", source)
    reg = plugins.discover(tmp_path)
    assert reg.plugins == {} and [e.plugin for e in reg.errors] == ["toy"]


def test_same_priority_claim_is_a_conflict(tmp_path: Path) -> None:
    """Two plugins with the same priority claiming one file give a conflict, not a silent pick."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    _plugin(
        tmp_path, "twin", GOOD.format(name="twin", priority=10).replace('("twin.json",)', '("toy.json",)')
    )
    reg = plugins.discover(tmp_path)
    with pytest.raises(plugins.RouteConflict, match="toy, twin"):
        reg.route("toy.json")


def test_higher_priority_wins(tmp_path: Path) -> None:
    """With different priorities the higher one claims the file."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    _plugin(
        tmp_path, "twin", GOOD.format(name="twin", priority=20).replace('("twin.json",)', '("toy.json",)')
    )
    assert plugins.discover(tmp_path).route("toy.json") == ("twin", "manifest")


def test_disabled_plugin_is_not_loaded(tmp_path: Path) -> None:
    """[plugins] disabled skips a folder."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    assert plugins.discover(tmp_path, disabled=["toy"]).plugins == {}


def test_base_defaults_are_generic() -> None:
    """PackageType defaults: inventory passes components through; names lowercase; versions numeric order."""
    pt = base.PackageType()
    assert pt.norm_name("Flask") == "flask"
    assert sorted(["1.10", "1.9"], key=pt.version_key) == ["1.9", "1.10"]


def test_base_kind_of_skips_vendor_dirs() -> None:
    """The generic kind_of routes a manifest by name but never one inside a declared vendor_dirs folder."""

    class Vendored(base.PackageType):
        """Toy with a vendor folder."""

        manifests = ("toy.json",)
        lockfiles = ("toy.lock",)
        vendor_dirs = ("deps",)

    pt = Vendored()
    assert (pt.kind_of("a/toy.json"), pt.kind_of("toy.lock")) == ("manifest", "lockfile")
    assert (pt.kind_of("deps/x/toy.json"), pt.kind_of("a/deps/toy.lock")) == (None, None)
    assert pt.kind_of("deps.toy.json") is None and pt.kind_of("deps/toy.json.bak") is None
    # A file named like the folder is not inside it.
    assert pt.vendored("a/deps/x") and not pt.vendored("a/deps")


def test_safe_isolates_a_failing_hook() -> None:
    """safe() turns an exception into a recorded plugin error and returns the default (design rule 5)."""

    def boom() -> list[str]:
        """Fail like a broken hook."""
        raise ValueError("bad hook")

    value, error = pipeline.safe("toy", "inventory", boom, default=[])
    assert value == [] and error is not None
    assert (error.plugin, error.hook) == ("toy", "inventory") and "bad hook" in error.error
    ok, none = pipeline.safe("toy", "inventory", lambda: ["x"], default=[])
    assert ok == ["x"] and none is None


def test_enabled_list_limits_loading(tmp_path: Path) -> None:
    """[plugins] enabled names the only folders to load; '*' loads all."""
    _plugin(tmp_path, "toy", GOOD.format(name="toy", priority=10))
    _plugin(tmp_path, "twin", GOOD.format(name="twin", priority=5))
    assert list(plugins.discover(tmp_path, enabled=["twin"]).plugins) == ["twin"]
    assert sorted(plugins.discover(tmp_path, enabled=["*"]).plugins) == ["toy", "twin"]
