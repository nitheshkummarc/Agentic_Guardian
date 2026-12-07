"""npm plan_fix: direct edits keep the spec prefix, transitive copies get overrides, the rest is manual."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from guardian.core import plugins
from guardian.packages.npm import inventory, remedy


def project(
    tmp: Path, manifest: dict[str, Any] | None, packages: dict[str, Any], v1: bool = False
) -> list[inventory.Lock]:
    """Write package.json (unless None) and a lockfile (v3 packages, or v1 nested dependencies); parse it."""
    tmp.mkdir(parents=True, exist_ok=True)
    if manifest is not None:
        (tmp / "package.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    doc: dict[str, Any] = {"name": "app", "lockfileVersion": 1 if v1 else 3}
    if v1:
        doc["dependencies"] = packages
    else:
        doc["packages"] = {"": {"name": "app", **(manifest or {})}, **packages}
    (tmp / "package-lock.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return inventory.read_locks(tmp, ["package-lock.json"])


def fix(tmp: Path, locks: list[inventory.Lock], name: str, versions: list[str], to: str) -> Any:
    """Call plan_fix with a context that only carries the snapshot path."""
    return remedy.plan_fix(SimpleNamespace(snapshot=tmp), locks, name, versions, to)  # type: ignore[arg-type]


def edits_of(f: Any) -> list[tuple[str, list[str], str | None, str]]:
    """(file, key path, old, value) of each edit."""
    return [(e.file, e.path, e.old, e.value) for e in f.edits]


def test_direct_dependency_exact_and_caret_specs_keep_their_prefix(tmp_path: Path) -> None:
    """An exact spec becomes the target; ^ and ~ stay in front of it; devDependencies are edited in place."""
    m = {"dependencies": {"lodash": "^4.17.4", "debug": "2.6.8"}, "devDependencies": {"ms": "~2.0.0"}}
    locks = project(
        tmp_path,
        m,
        {
            "node_modules/lodash": {"version": "4.17.4"},
            "node_modules/debug": {"version": "2.6.8"},
            "node_modules/ms": {"version": "2.0.0", "dev": True},
        },
    )
    assert edits_of(fix(tmp_path, locks, "lodash", ["4.17.4"], "4.18.0")) == [
        ("package.json", ["dependencies", "lodash"], "^4.17.4", "^4.18.0")
    ]
    assert edits_of(fix(tmp_path, locks, "debug", ["2.6.8"], "2.6.9")) == [
        ("package.json", ["dependencies", "debug"], "2.6.8", "2.6.9")
    ]
    assert edits_of(fix(tmp_path, locks, "ms", ["2.0.0"], "2.1.3")) == [
        ("package.json", ["devDependencies", "ms"], "~2.0.0", "~2.1.3")
    ]


def test_transitive_only_package_gets_an_override_with_the_target(tmp_path: Path) -> None:
    """A package only under another package is pinned through overrides (npm 8.3+), noted on the plan."""
    locks = project(
        tmp_path,
        {"dependencies": {"debug": "2.6.8"}},
        {
            "node_modules/debug": {"version": "2.6.8", "dependencies": {"ms": "2.0.0"}},
            "node_modules/ms": {"version": "2.0.0"},
        },
    )
    f = fix(tmp_path, locks, "ms", ["2.0.0"], "2.1.3")
    assert edits_of(f) == [("package.json", ["overrides", "ms"], None, "2.1.3")]
    assert f.notes == [remedy.OVERRIDES_NOTE] and f.manual is None


def test_direct_with_a_nested_vulnerable_copy_also_overrides_with_a_reference(tmp_path: Path) -> None:
    """Direct spec is bumped and nested copies follow it through "$name" (a literal would be EOVERRIDE)."""
    locks = project(
        tmp_path,
        {"dependencies": {"ms": "2.0.0", "debug": "2.6.8"}},
        {
            "node_modules/ms": {"version": "2.0.0"},
            "node_modules/debug": {"version": "2.6.8"},
            "node_modules/debug/node_modules/ms": {"version": "0.7.1"},
        },
    )
    assert edits_of(fix(tmp_path, locks, "ms", ["0.7.1", "2.0.0"], "2.1.3")) == [
        ("package.json", ["dependencies", "ms"], "2.0.0", "2.1.3"),
        ("package.json", ["overrides", "ms"], None, "$ms"),
    ]


def test_safe_direct_copy_keeps_its_spec_and_nested_copies_follow_it(tmp_path: Path) -> None:
    """B-054: direct ^3.5.9 at a safe 3.7.4 is never rewritten; nested 2.0.46 follows it via "$name"."""
    locks = project(
        tmp_path,
        {"dependencies": {"mongodb": "^3.5.9", "mongoose": "4.2.4"}},
        {
            "node_modules/mongodb": {"version": "3.7.4"},
            "node_modules/mongoose": {"version": "4.2.4"},
            "node_modules/mongoose/node_modules/mongodb": {"version": "2.0.46"},
        },
    )
    assert edits_of(fix(tmp_path, locks, "mongodb", ["2.0.46"], "3.1.13")) == [
        ("package.json", ["overrides", "mongodb"], None, "$mongodb")
    ]


def test_v1_lockfile_nested_copy_gets_an_override(tmp_path: Path) -> None:
    """A lockfileVersion 1 nested dependency (npm 6) is found by install path and overridden."""
    locks = project(
        tmp_path,
        {"dependencies": {"debug": "2.6.8"}},
        {
            "debug": {
                "version": "2.6.8",
                "requires": {"ms": "2.0.0"},
                "dependencies": {"ms": {"version": "2.0.0"}},
            }
        },
        v1=True,
    )
    assert edits_of(fix(tmp_path, locks, "ms", ["2.0.0"], "2.1.3")) == [
        ("package.json", ["overrides", "ms"], None, "2.1.3")
    ]


def test_specs_v1_cannot_rewrite_give_manual_plans(tmp_path: Path) -> None:
    """Git, tag, range and alias specs, and a nested override object, are manual with the spec named."""
    for i, spec in enumerate(("github:lodash/lodash", "latest", ">=4.0.0 <5", "npm:lodash@4.17.4")):
        root = tmp_path / str(i)
        locks = project(
            root, {"dependencies": {"lodash": spec}}, {"node_modules/lodash": {"version": "4.17.4"}}
        )
        f = fix(root, locks, "lodash", ["4.17.4"], "4.18.0")
        assert (
            f.edits == []
            and f.manual == f"package.json dependencies.lodash is {spec!r}, not a registry version v1 edits"
        )
    nested = tmp_path / "nested"
    locks = project(
        nested,
        {"dependencies": {"debug": "2.6.8"}, "overrides": {"ms": {".": "2.0.0"}}},
        {"node_modules/debug": {"version": "2.6.8"}, "node_modules/ms": {"version": "2.0.0"}},
    )
    assert (
        fix(nested, locks, "ms", ["2.0.0"], "2.1.3").manual
        == "package.json overrides.ms is a nested override; v1 does not merge it"
    )


def test_lockfile_without_manifest_or_package_not_in_a_lockfile_is_manual(tmp_path: Path) -> None:
    """No package.json beside the lockfile, or no lockfile entry at a planned version, gives a manual plan."""
    locks = project(tmp_path / "a", None, {"node_modules/ms": {"version": "2.0.0"}})
    assert (
        fix(tmp_path / "a", locks, "ms", ["2.0.0"], "2.1.3").manual
        == "package-lock.json has no package.json beside it"
    )
    locks = project(
        tmp_path / "b", {"dependencies": {"ms": "2.1.3"}}, {"node_modules/ms": {"version": "2.1.3"}}
    )
    f = fix(tmp_path / "b", locks, "ms", ["2.0.0"], "2.1.3")
    assert f.edits == []
    assert f.manual == "ms at 2.0.0 is in no package-lock.json or npm-shrinkwrap.json"


def test_plan_edits_apply_cleanly_through_core_edits(tmp_path: Path) -> None:
    """The npm apply hook (generic core/edits.py) applies plan_fix edits; the JSON holds the new values."""
    locks = project(
        tmp_path,
        {"dependencies": {"ms": "2.0.0", "debug": "2.6.8"}},
        {
            "node_modules/ms": {"version": "2.0.0"},
            "node_modules/debug": {"version": "2.6.8"},
            "node_modules/debug/node_modules/ms": {"version": "0.7.1"},
        },
    )
    f = fix(tmp_path, locks, "ms", ["0.7.1", "2.0.0"], "2.1.3")
    assert plugins.discover().plugins["npm"].apply(tmp_path, f.edits) == ["package.json"]
    doc = json.loads((tmp_path / "package.json").read_text(encoding="utf-8"))
    assert doc["dependencies"]["ms"] == "2.1.3" and doc["overrides"] == {"ms": "$ms"}


def test_version_key_follows_semver_precedence() -> None:
    """B-057: semver.org 2.0.0 section 11 example order; a prerelease sorts below its release."""
    order = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.10.0",
        "2.0.0",
    ]
    npm = plugins.discover().plugins["npm"]
    assert sorted(reversed(order), key=npm.version_key) == order
    assert npm.version_key("1.0.0+build.5") == npm.version_key("1.0.0")


def test_a_prerelease_fix_never_stands_in_for_its_release() -> None:
    """B-057: fixes at 1.1.6-alpha.6 and 1.1.6 need 1.1.6; the prerelease is below it under semver."""
    from guardian.steps import s5_plans

    npm = plugins.discover().plugins["npm"]
    assert s5_plans.lowest_fix(["0.0.5"], [["1.1.6-alpha.6"], ["1.1.6"]], npm.version_key) == "1.1.6"
