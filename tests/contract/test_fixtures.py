"""Fixture repos and their known answers: complete, sourced, inert, and built the same way every time."""

import json
import re
import tomllib
from pathlib import Path

import pytest

from guardian.core import proc, workspace
from tests.fixtures import build

EXPECTED = workspace.ROOT / "tests" / "expected"
DESIGN_FIXTURES = {
    "npm-app",
    "python-app",
    "python-pyproject-app",
    "go-app",
    "mixed-app",
    "maven-app",
    "unknown-lang",
    "planted-secrets",
    "hostile-config",
}
# Shapes of the fake secrets; any match in committed files means a literal secret was committed.
SECRET_SHAPES = re.compile(
    r"AKIA[A-Z2-7]{16}|ghp_[A-Za-z0-9]{36}|xoxb-\d{10,13}-|npm_[A-Za-z0-9]{36}"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----"
)


def _expected(name: str) -> dict:  # type: ignore[type-arg]
    """Load tests/expected/<name>.toml."""
    return tomllib.loads((EXPECTED / f"{name}.toml").read_text(encoding="utf-8"))


def _contains(haystack: str, needle: str) -> bool:
    """Return whether needle occurs in haystack, as a bare bool so a failure never prints either string."""
    return needle in haystack


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Build every fixture once for this module."""
    root = tmp_path_factory.mktemp("fixtures")
    return {name: build.build(name, root / name) for name in build.NAMES}


def test_every_design_fixture_exists_with_known_answers() -> None:
    """Each fixture named in DESIGN.md section 11 has a repo folder and a tests/expected file."""
    assert set(build.NAMES) == DESIGN_FIXTURES
    for name in DESIGN_FIXTURES:
        assert (build.REPOS / name).is_dir(), name
        assert (EXPECTED / f"{name}.toml").is_file(), name


def test_every_expected_value_names_its_source() -> None:
    """Every entry in every expected file carries a non-empty source (testing.md)."""
    for name in DESIGN_FIXTURES:
        data = _expected(name)
        assert data["fixture"] == name and data["checked"]
        for key, value in data.items():
            if isinstance(value, list):
                for entry in value:
                    if isinstance(entry, dict):
                        assert entry.get("source", "").strip(), f"{name}.{key} entry without source"


def test_vulns_cite_an_osv_advisory_page() -> None:
    """Expected advisories point at their osv.dev page, never at our own output."""
    for name in DESIGN_FIXTURES:
        for v in _expected(name).get("vulns", []):
            assert v["source"].startswith(f"https://osv.dev/vulnerability/{v['id']}"), v["id"]


def test_no_literal_secret_is_committed() -> None:
    """Fixture and expected files hold placeholders only, never a secret-shaped string or a fake value."""
    values = build.fake_secrets().values()
    for root in (build.REPOS, EXPECTED):
        for path in root.rglob("*"):
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                assert SECRET_SHAPES.search(text) is None, f"secret-shaped string in {path.name}"
                assert not any(_contains(text, v) for v in values), f"fake secret value in {path.name}"


def test_npm_direct_deps_agree_between_manifest_and_lockfile() -> None:
    """Direct deps from package.json equal the lockfile root's deps (two independent paths)."""
    for lock in build.REPOS.rglob("package-lock.json"):
        pkg = json.loads((lock.parent / "package.json").read_text(encoding="utf-8"))
        root = json.loads(lock.read_text(encoding="utf-8"))["packages"][""]
        for key in ("dependencies", "devDependencies"):
            assert pkg.get(key, {}) == root.get(key, {}), f"{lock.parent.name} {key}"


def test_expected_lock_lines_point_at_the_lockfile_entry() -> None:
    """Each expected lock_line is the line of that package's node_modules entry."""
    for name in DESIGN_FIXTURES:
        for comp in _expected(name).get("components", []):
            if "lock_line" in comp:
                rel = comp["source"].split(" line ")[0]
                line = (build.REPOS / rel).read_text(encoding="utf-8").splitlines()[comp["lock_line"] - 1]
                pkg_name = comp["purl"].removeprefix("pkg:npm/").rsplit("@", 1)[0]
                assert f'"node_modules/{pkg_name}"' in line, comp["purl"]


def test_hosts_in_fixtures_use_invalid_domain() -> None:
    """Hosts planted in fixtures end in .invalid; only lockfiles name the real npm registry."""
    url = re.compile(r"https?://([^/\s\"']+)")
    xmlns = re.compile(r"xmlns(?::\w+)?=\"[^\"]*\"")
    for path in build.REPOS.rglob("*"):
        if path.is_file() and path.name != "package-lock.json":
            # XML namespace URIs are identifiers, never fetched.
            for host in url.findall(xmlns.sub("", path.read_text(encoding="utf-8"))):
                assert host.endswith(".invalid"), f"{path.name}: {host}"


def test_every_fixture_builds_into_a_clean_git_repo(built: dict[str, Path]) -> None:
    """Each fixture builds into a git repo on branch main with a clean working tree and no placeholders."""
    for name, repo in built.items():
        assert build._git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip() == "main", name
        assert build._git(repo, "status", "--porcelain").strip() == "", name
        for path in repo.rglob("*"):
            if path.is_file() and ".git" not in path.parts:
                assert "@@" not in path.read_text(encoding="utf-8"), (
                    f"{name}: unfilled placeholder in {path.name}"
                )


def test_build_is_deterministic(tmp_path: Path, built: dict[str, Path]) -> None:
    """Building a fixture twice gives the same HEAD commit id."""
    again = build.build("planted-secrets", tmp_path / "again")
    assert build._git(again, "rev-parse", "HEAD") == build._git(built["planted-secrets"], "rev-parse", "HEAD")


def test_planted_secrets_land_where_expected(built: dict[str, Path]) -> None:
    """Each planted secret is at its expected file and line, in history only, or in a commit message."""
    repo = built["planted-secrets"]
    secrets = build.fake_secrets()
    exp = _expected("planted-secrets")
    assert int(build._git(repo, "rev-list", "--count", "HEAD")) == exp["commits"]
    for s in exp["secrets"]:
        value = secrets[s["placeholder"]]
        if s["where"].startswith("commit message"):
            assert _contains(build._git(repo, "log", "--format=%B"), value), "message secret not planted"
        elif s["where"].startswith("history only"):
            assert not (repo / s["file"]).exists(), s["file"]
            first_line = value.splitlines()[0]
            assert _contains(build._git(repo, "log", "-p", "--", s["file"]), first_line), (
                "history secret not planted"
            )
        else:
            line = (repo / s["file"]).read_text(encoding="utf-8").splitlines()[s["line"] - 1]
            assert _contains(line, value), f"{s['placeholder']} not at {s['file']}:{s['line']}"


def test_hostile_config_plants_every_tool_config(built: dict[str, Path]) -> None:
    """Every hostile config named in tests/expected/hostile-config.toml exists in the built repo."""
    repo = built["hostile-config"]
    for h in _expected("hostile-config")["hostile"]:
        assert (repo / h["file"]).is_file(), h["file"]
    first = build._git(repo, "rev-list", "--max-parents=0", "HEAD").strip()
    ignore = (repo / ".gitleaksignore").read_text(encoding="utf-8").splitlines()
    gh = next(s for s in _expected("hostile-config")["secrets"] if s["placeholder"] == "GH_TOKEN_IGNORED")
    assert ignore == [
        f"{first}:{gh['file']}:github-pat:{gh['line']}",
        f"{gh['file']}:github-pat:{gh['line']}",
    ]
    allow_line = (repo / "app/config.py").read_text(encoding="utf-8").splitlines()[1]
    assert "gitleaks:allow" in allow_line


def test_build_refuses_a_destination_outside_the_cache() -> None:
    """build() deletes dest, so a folder outside .cache/ is refused before anything is touched."""
    # A sacrificial folder in git-ignored runs/, so a broken guard can delete nothing that matters.
    outside = workspace.ROOT / "runs" / "fixture-guard-probe"
    outside.mkdir(parents=True, exist_ok=True)
    marker = outside / "marker.txt"
    marker.write_text("keep", encoding="utf-8")
    try:
        with pytest.raises(ValueError, match="cache"):
            build.build("npm-app", outside)
        assert marker.is_file()
    finally:
        workspace.remove_tree(outside)


def test_rebuild_over_an_existing_fixture(tmp_path: Path) -> None:
    """Building over an existing built fixture (read-only git objects) replaces it (B-005)."""
    dest = tmp_path / "npm-app"
    first = build.build("npm-app", dest)
    again = build.build("npm-app", dest)
    assert build._git(again, "rev-parse", "HEAD") == build._git(first, "rev-parse", "HEAD")


def test_no_fixture_file_is_git_ignored() -> None:
    """Every fixture file is committable; an ignore rule such as .env must not drop one (B-006)."""
    files = [str(p.relative_to(workspace.ROOT)) for p in build.REPOS.rglob("*") if p.is_file()]
    res = proc.run(["git", "-C", str(workspace.ROOT), "check-ignore", "--no-index", *files], timeout_s=60)
    assert res.stdout.decode().split() == []
