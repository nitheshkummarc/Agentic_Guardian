"""Python plugin hooks on known answers: inventory, names, versions, leaks, reachability, plans, sandbox."""

import json
from pathlib import Path

import pytest

from guardian.core import config, evidence, plugins, workspace
from guardian.core.base import ToolRefused
from guardian.core.context import Ctx
from guardian.core.models import Component, S2Result
from guardian.packages.python import agent_tools, inventory, leaks, reachability, remedy
from guardian.packages.python import sandbox as py_sandbox
from guardian.steps import s1_intake, s2_inventory
from tests.fixtures import build

REAL = plugins.discover()
PY = REAL.plugins["python"]
CFG = config.load()
FIXTURES = workspace.ROOT / "tests" / "fixtures" / "repos"


def repo_ctx(tmp: Path, files: dict[str, str]) -> Ctx:
    """Commit files into a fresh git repo under tmp, run s1 and s2 with the real plugins, return a Ctx."""
    src = tmp / "repo"
    workspace.remove_tree(src)
    for rel, text in files.items():
        (src / rel).parent.mkdir(parents=True, exist_ok=True)
        (src / rel).write_text(text, encoding="utf-8")
    build._git(src, "init", "-q", "-b", "main")
    build._git(src, "add", "-A", "-f")
    build._git(src, "commit", "-q", "-m", "initial")
    run, _ = s1_intake.intake(str(src), consent_by="Tester", cfg=CFG, runs_dir=tmp / "runs", registry=REAL)
    s2_inventory.inventory(run, CFG, REAL)
    return Ctx(run, CFG, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")


def fixture_ctx(tmp: Path, name: str) -> Ctx:
    """Build a fixture, run s1 and s2 with the real plugins, return a Ctx on the run."""
    repo = build.build(name, tmp / "fixtures" / name)
    run, _ = s1_intake.intake(str(repo), consent_by="Tester", cfg=CFG, runs_dir=tmp / "runs", registry=REAL)
    s2_inventory.inventory(run, CFG, REAL)
    return Ctx(run, CFG, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")


# Contract and routing


def test_contract_fields() -> None:
    """The plugin declares pypi, requirements, PEP 621, Pipfile, lockfile patterns and installed-copy dirs."""
    assert PY.name == "python" and PY.purl_types == ("pypi",)
    assert {"requirements*.txt", "pyproject.toml", "Pipfile"} <= set(PY.manifests)
    assert {"Pipfile.lock", "poetry.lock", "uv.lock"} <= set(PY.lockfiles)
    assert {"site-packages", ".venv"} <= set(PY.vendor_dirs)


@pytest.mark.parametrize(
    ("rel", "kind"),
    [
        ("requirements.txt", "manifest"),
        ("api/requirements-dev.txt", "manifest"),
        ("requirements/base.txt", "manifest"),
        ("pyproject.toml", "manifest"),
        ("Pipfile", "manifest"),
        ("Pipfile.lock", "lockfile"),
        ("poetry.lock", "lockfile"),
        (".venv/lib/python3.11/site-packages/x/requirements.txt", None),
        ("lib/site-packages/pkg/pyproject.toml", None),
        ("venv/requirements.txt", None),
        (".venv/requirements.txt", None),
        ("docs/notes.txt", None),
    ],
)
def test_kind_of_routes_project_files_not_installed_copies(rel: str, kind: str | None) -> None:
    """Project manifests and lockfiles are routed; copies inside installed-package folders are not."""
    assert PY.kind_of(rel) == kind


# Names and versions


@pytest.mark.parametrize(
    ("name", "norm"),
    [("Requests", "requests"), ("zope.interface", "zope-interface"), ("my__pkg", "my-pkg"), ("A-_.b", "a-b")],
)
def test_norm_name_is_pep_503(name: str, norm: str) -> None:
    """PEP 503: runs of -, _ and . become one -, lowercased (Syft 1.57.2 writes the same purl names)."""
    assert PY.norm_name(name) == norm


# PEP 440 section "Summary of permitted suffixes and relative ordering", the example list in order.
PEP440_ORDER = [
    "1.dev0",
    "1.0.dev456",
    "1.0a1",
    "1.0a2.dev456",
    "1.0a12.dev456",
    "1.0a12",
    "1.0b1.dev456",
    "1.0b2",
    "1.0b2.post345.dev456",
    "1.0b2.post345",
    "1.0rc1.dev456",
    "1.0rc1",
    "1.0",
    "1.0+abc.5",
    "1.0+abc.7",
    "1.0+5",
    "1.0.post456.dev34",
    "1.0.post456",
    "1.0.15",
    "1.1.dev1",
]


def test_version_key_follows_the_pep_440_example_order() -> None:
    """Sorting the shuffled PEP 440 example list by version_key gives the PEP's own order."""
    shuffled = sorted(PEP440_ORDER, key=lambda v: v[::-1])
    assert sorted(shuffled, key=PY.version_key) == PEP440_ORDER
    assert len({PY.version_key(v) for v in PEP440_ORDER}) == len(PEP440_ORDER)


@pytest.mark.parametrize(
    ("a", "b"),
    [("1.0", "1.0.0"), ("1.0c1", "1.0rc1"), ("1.0-1", "1.0.post1"), ("1.0alpha1", "1.0a1"), ("V2.1", "2.1")],
)
def test_version_key_equal_spellings(a: str, b: str) -> None:
    """PEP 440 normalisation: trailing zeros, c/rc, -N post, alpha/a and a leading v compare equal."""
    assert PY.version_key(a) == PY.version_key(b)


def test_version_key_first_part_is_the_major() -> None:
    """s5 reads key[:1] as the major: 2.x differs from 1.x, 1.9 and 1.10.2 share it; an epoch dominates."""
    k = PY.version_key
    assert k("1.9")[:1] == k("1.10.2")[:1] != k("2.0")[:1]
    assert k("1!0.1") > k("9.9")


# requirements*.txt parsing


REQS = (
    "# comment\n"
    "Requests==2.19.1  # inline\n"
    "PyYAML==5.3.1 \\\n"
    "    --hash=sha256:aaaa\n"
    "zope.interface==5.0.0\n"
    'my_pkg[extra1]==1.0.0 ; python_version >= "3.8"\n'
    "flask>=2.0\n"
    "django===3.2.0\n"
    "numpy==1.*\n"
    "-r sub/base.txt\n"
    "-c constraints.txt\n"
    "-e git+https://github.invalid/x/y.git#egg=y\n"
    "--index-url https://pypi.example.invalid/simple\n"
    "pkg @ https://files.example.invalid/pkg-1.0.tar.gz\n"
)


def test_requirements_entries_pins_lines_and_reasons(tmp_path: Path) -> None:
    """Each entry keeps its first line; == and === pins carry a version; others name why not (Syft probe)."""
    (tmp_path / "sub").mkdir()
    (tmp_path / "requirements.txt").write_text(REQS, encoding="utf-8")
    (tmp_path / "sub" / "base.txt").write_text("six==1.10.0\n", encoding="utf-8")
    got = {
        (e.file, e.line, e.name, e.version, e.hashes, e.reason)
        for e in inventory.requirements(tmp_path, "requirements.txt")
    }
    assert got == {
        ("requirements.txt", 2, "requests", "2.19.1", False, None),
        ("requirements.txt", 3, "pyyaml", "5.3.1", True, None),
        ("requirements.txt", 5, "zope-interface", "5.0.0", False, None),
        ("requirements.txt", 6, "my-pkg", "1.0.0", False, None),
        ("requirements.txt", 7, "flask", None, False, inventory.UNPINNED),
        ("requirements.txt", 8, "django", "3.2.0", False, None),
        ("requirements.txt", 9, "numpy", None, False, inventory.UNPINNED),
        ("requirements.txt", 11, None, None, False, inventory.CONSTRAINTS),
        ("requirements.txt", 12, None, None, False, inventory.EDITABLE),
        ("requirements.txt", 14, "pkg", None, False, inventory.NOT_REGISTRY),
        ("sub/base.txt", 1, "six", "1.10.0", False, None),
    }


def test_requirements_include_cycle_and_escape_are_bounded(tmp_path: Path) -> None:
    """An -r cycle reads each file once; -r ../x outside the root is a gap even when it exists."""
    root = tmp_path / "proj"
    root.mkdir()
    (tmp_path / "outside.txt").write_text("evil==1.0\n", encoding="utf-8")
    (root / "requirements.txt").write_text("-r a.txt\n-r ../outside.txt\nsix==1.10.0\n", encoding="utf-8")
    (root / "a.txt").write_text("-r requirements.txt\nattrs==19.1.0\n", encoding="utf-8")
    got = inventory.requirements(root, "requirements.txt")
    assert sorted((e.file, e.name) for e in got if e.version) == [
        ("a.txt", "attrs"),
        ("requirements.txt", "six"),
    ]
    assert [(e.line, e.reason) for e in got if e.reason] == [(2, inventory.INCLUDE_MISSING)]


# PEP 621 and Pipfile


PIPFILE = (
    '[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n\n'
    '[packages]\nurllib3 = "==1.24.1"\nclick = "*"\nattrs = {version = "==19.1.0"}\n\n'
    '[dev-packages]\npytest = "==4.0.0"\n'
)


def test_pipfile_entries_dev_flags_and_lines() -> None:
    """[packages] pins are prod, [dev-packages] pins dev; "*" is unpinned; each keeps its key's line."""
    got = {(e.line, e.name, e.version, e.dev, e.reason) for e in inventory.pipfile(PIPFILE, "Pipfile")}
    assert got == {
        (6, "urllib3", "1.24.1", False, None),
        (7, "click", None, False, inventory.UNPINNED),
        (8, "attrs", "19.1.0", False, None),
        (11, "pytest", "4.0.0", True, None),
    }


def test_pyproject_entries_from_known_answers() -> None:
    """python-pyproject-app: jinja2==2.10 on line 6 is a pin, click>=8.0 on line 7 a gap (tests/expected)."""
    exp = build.expected("python-pyproject-app")
    text = (FIXTURES / "python-pyproject-app" / "pyproject.toml").read_text(encoding="utf-8")
    entries = inventory.pyproject(text, "pyproject.toml")
    pins = {(f"pkg:pypi/{e.name}@{e.version}", e.line) for e in entries if e.version}
    assert pins == {(c["purl"], c["line"]) for c in exp["components"]}
    gaps = {(e.text, e.line, e.reason) for e in entries if e.reason}
    assert gaps == {(g["entry"], g["line"], g["reason"]) for g in exp["gaps"]}


def test_pyproject_optional_dependencies_have_unknown_dev() -> None:
    """Optional-dependencies pins are extras, so dev is None; [project] dependencies are prod."""
    text = (
        '[project]\nname = "x"\nversion = "1"\ndependencies = ["six==1.10.0"]\n\n'
        '[project.optional-dependencies]\ntest = ["pytest==8.3.0"]\n'
    )
    got = {(e.name, e.line, e.dev) for e in inventory.pyproject(text, "pyproject.toml")}
    assert got == {("six", 4, False), ("pytest", 7, None)}


def test_pyproject_without_project_table_has_no_entries() -> None:
    """A tool-only pyproject.toml (no [project]) gives no entries and no error."""
    assert inventory.pyproject("[tool.ruff]\nline-length = 100\n", "pyproject.toml") == []


def test_build_keeps_every_component_sharing_a_name_and_version() -> None:
    """Two Syft purls with one PEP 503 name and version both stay and both get the pin (B-067)."""
    comps = [
        Component(purl=p, type="pypi", name=n, version="2.10", locations=[], found_by=["syft"], evidence=[])
        for p, n in (("pkg:pypi/Jinja2@2.10", "Jinja2"), ("pkg:pypi/jinja2@2.10", "jinja2"))
    ]
    entry = inventory.parse_req("requirements", "requirements.txt", 3, "jinja2==2.10", None)
    got = inventory.build([entry], comps, {"requirements.txt": "E1"}).components
    assert [(c.purl, c.direct, c.lines) for c in got] == [
        ("pkg:pypi/Jinja2@2.10", True, {"requirements.txt": 3}),
        ("pkg:pypi/jinja2@2.10", True, {"requirements.txt": 3}),
    ]


# Inventory through s2


@pytest.fixture(scope="module")
def python_app(tmp_path_factory: pytest.TempPathFactory) -> Ctx:
    """python-app through s1 and s2 with the real plugins."""
    return fixture_ctx(tmp_path_factory.mktemp("py"), "python-app")


def test_python_app_inventory_equals_known_answers(python_app: Ctx) -> None:
    """Direct flag, requirements line per component and the flask gap equal tests/expected/python-app.toml."""
    exp = build.expected("python-app")
    res = python_app.run.read_step("s2", S2Result)
    comps = {c.purl: c for c in res.components if c.type == "pypi"}
    assert set(comps) == {c["purl"] for c in exp["components"]}
    for c in exp["components"]:
        got = comps[c["purl"]]
        assert got.direct is c["direct"] and got.lines == {"requirements.txt": c["line"]}
        assert got.found_by == ["python", "syft"] and got.dev is None
    gaps = {(g.path, g.entry, g.reason) for g in res.gaps}
    assert {("requirements.txt", g["entry"], g["reason"]) for g in exp["gaps"]} <= gaps
    assert res.plugin_errors == []


def test_pyproject_fills_the_syft_gap(tmp_path: Path) -> None:
    """Syft reads no PEP 621 dependencies (SAFETY.md); the plugin adds jinja2@2.10 found by python only."""
    ctx = fixture_ctx(tmp_path, "python-pyproject-app")
    res = ctx.run.read_step("s2", S2Result)
    comps = [c for c in res.components if c.type == "pypi"]
    assert [(c.purl, c.found_by, c.direct, c.dev, c.lines, c.locations) for c in comps] == [
        ("pkg:pypi/jinja2@2.10", ["python"], True, False, {"pyproject.toml": 6}, ["pyproject.toml"])
    ]
    assert comps[0].evidence and ("pyproject.toml", "click>=8.0") in {(g.path, g.entry) for g in res.gaps}
    # Located now, so no generic "no component found in this file" gap remains.
    assert ("pyproject.toml", None) not in {(g.path, g.entry) for g in res.gaps}


def test_pipfile_components_and_syft_lockfile_untouched(tmp_path: Path) -> None:
    """Pipfile pins are added with dev flags; a Pipfile.lock component Syft found keeps found_by syft."""
    lock = json.dumps(
        {
            "_meta": {"hash": {"sha256": "x"}, "pipfile-spec": 6, "requires": {}, "sources": []},
            "default": {"six": {"hashes": [], "version": "==1.10.0"}},
            "develop": {},
        }
    )
    ctx = repo_ctx(tmp_path, {"Pipfile": PIPFILE, "Pipfile.lock": lock})
    comps = {c.purl: c for c in ctx.run.read_step("s2", S2Result).components if c.type == "pypi"}
    assert (comps["pkg:pypi/urllib3@1.24.1"].dev, comps["pkg:pypi/pytest@4.0.0"].dev) == (False, True)
    assert comps["pkg:pypi/attrs@19.1.0"].found_by == ["python"]
    assert comps["pkg:pypi/six@1.10.0"].found_by == ["syft"] and comps["pkg:pypi/six@1.10.0"].direct is None


# Leaks


def test_index_credentials_found_never_stored(tmp_path: Path) -> None:
    """User:password and token index URLs are secrets; ${VAR}, ssh users, vendor_dirs not; no value kept."""
    files = {
        "requirements.txt": "--extra-index-url https://ci:Sup3rSecretPw@pypi.example.invalid/simple\nsix==1.10.0\n",
        "pip.conf": "[global]\nindex-url = https://tok3nValue9@pypi.example.invalid/simple\n",
        "Pipfile": '[[source]]\nurl = "https://u:${PIP_PASSWORD}@pypi.example.invalid/simple"\nname = "x"\n',
        "requirements-vcs.txt": "y @ git+ssh://git@github.invalid/x/y.git\n",
        ".venv/pip.conf": "[global]\nindex-url = https://tok3nValue9@pypi.example.invalid/simple\n",
    }
    ctx = repo_ctx(tmp_path, files)
    found = PY.leaks(ctx, sorted(files))
    assert [(s.file, s.line, s.rule, s.at_head) for s in found] == [
        ("pip.conf", 2, leaks.RULE, True),
        ("requirements.txt", 1, leaks.RULE, True),
    ]
    stored = (ctx.run.root / "evidence.jsonl").read_text(encoding="utf-8")
    assert "Sup3rSecretPw" not in stored and "tok3nValue9" not in stored
    assert all("Sup3rSecretPw" not in s.model_dump_json() for s in found)


# Reachability and agent tools


def test_reachability_r1_for_imports_never_r0(python_app: Ctx) -> None:
    """python-app imports requests (app.py line 1): R1 with the site; urllib3, not imported, stays unknown."""
    comps = python_app.run.read_step("s2", S2Result).components
    got = PY.reachability(python_app, comps)
    assert set(got) == {"pkg:pypi/requests@2.19.1"}
    r = got["pkg:pypi/requests@2.19.1"]
    assert (r.level, r.sites) == ("R1", ["app.py:1"]) and r.evidence


def test_import_sites_forms_and_vendor_dirs(tmp_path: Path) -> None:
    """import a.b, import x as y, from p import q, python-<x> are found; .venv and site-packages skipped."""
    (tmp_path / "pkg").mkdir()
    (tmp_path / ".venv" / "lib").mkdir(parents=True)
    (tmp_path / "pkg" / "m.py").write_text(
        "import os, yaml.loader\nimport dateutil as du\nfrom jinja2 import Template\n# import fake\n"
        "from .local import thing\nfrom . import sibling\n",
        encoding="utf-8",
    )
    (tmp_path / ".venv" / "lib" / "x.py").write_text("import requests\n", encoding="utf-8")
    sites = reachability.import_sites(tmp_path)
    assert sites == {
        "os": ["pkg/m.py:1"],
        "yaml": ["pkg/m.py:1"],
        "dateutil": ["pkg/m.py:2"],
        "jinja2": ["pkg/m.py:3"],
    }
    assert reachability.modules_for("python-dateutil") == {"python_dateutil", "dateutil"}


def test_agent_tools_find_imports_and_call_sites(tmp_path: Path) -> None:
    """find_imports lists import lines; find_call_sites lists calls through bound names; bad names refused."""
    ctx = repo_ctx(
        tmp_path,
        {
            "app.py": "import requests as rq\nfrom jinja2 import Template, escape as esc\n"
            "rq.get('x')\nTemplate('y').render()\nesc('z')\nprint('requests.get')\n",
        },
    )
    tools = {t.name: t for t in PY.agent_tools(ctx)}
    assert set(tools) == {"find_imports", "find_call_sites"}
    assert tools["find_imports"].run(ctx, {"package": "Requests"}).text == "app.py:1"
    calls = tools["find_call_sites"].run(ctx, {"package": "jinja2"}).text.splitlines()
    assert calls == ["app.py:4: Template('y').render()", "app.py:5: esc('z')"]
    assert tools["find_call_sites"].run(ctx, {"package": "requests"}).text == "app.py:3: rq.get('x')"
    with pytest.raises(ToolRefused):
        agent_tools.find_imports(ctx, {"package": "../etc"})


# Plans


def plan_ctx(tmp: Path) -> Ctx:
    """Pins in two requirements files, a hashed pin, pyproject and Pipfile pins, a poetry.lock entry."""
    return repo_ctx(
        tmp,
        {
            "requirements.txt": "Requests==2.19.1  # web\nurllib3==1.24.1\nflask>=2.0\n",
            "requirements-dev.txt": "requests==2.19.1\npyyaml==5.3.1 \\\n    --hash=sha256:aaaa\n",
            "svc/pyproject.toml": '[project]\nname = "svc"\nversion = "1"\ndependencies = ["jinja2==2.10"]\n',
            "Pipfile": '[packages]\nattrs = "==19.1.0"\n',
            "lk/poetry.lock": '[[package]]\nname = "six"\nversion = "1.10.0"\ndescription = ""\n'
            'optional = false\npython-versions = "*"\nfiles = []\n\n[metadata]\nlock-version = "2.0"\n'
            'python-versions = "*"\ncontent-hash = "x"\n',
        },
    )


@pytest.fixture(scope="module")
def planned(tmp_path_factory: pytest.TempPathFactory) -> Ctx:
    """plan_ctx once per module."""
    return plan_ctx(tmp_path_factory.mktemp("plans"))


def test_plan_fix_rewrites_each_pin_line(planned: Ctx) -> None:
    """requests pinned in two files: one replace_line each, comment and the file's name spelling kept."""
    fix = PY.plan_fix(planned, "requests", ["2.19.1"], "2.32.4")
    assert fix.manual is None
    assert [(e.file, e.kind, e.line, e.old, e.value) for e in fix.edits] == [
        ("requirements-dev.txt", "replace_line", 1, "requests==2.19.1", "requests==2.32.4"),
        ("requirements.txt", "replace_line", 1, "Requests==2.19.1  # web", "Requests==2.32.4  # web"),
    ]


@pytest.mark.parametrize(
    ("name", "versions", "reason"),
    [
        ("pyyaml", ["5.3.1"], remedy.HASHED),
        ("jinja2", ["2.10"], remedy.V1_FORMAT),
        ("attrs", ["19.1.0"], remedy.V1_FORMAT),
        ("six", ["1.10.0"], remedy.V1_FORMAT),
        ("flask", ["2.0"], remedy.NOT_PINNED),
        ("idna", ["2.7"], remedy.TRANSITIVE),
        ("urllib3", ["1.25"], remedy.TRANSITIVE),
    ],
)
def test_plan_fix_manual_reasons(planned: Ctx, name: str, versions: list[str], reason: str) -> None:
    """Hashed pins, PEP 621, Pipfile, lockfiles, unpinned entries, unlisted packages are manual (Task 4)."""
    fix = PY.plan_fix(planned, name, versions, "99.0")
    assert (fix.manual, fix.edits) == (reason, [])


def test_v1_reasons_are_the_design_text() -> None:
    """The two reasons DESIGN.md section 3 Task 4 names are used word for word."""
    assert remedy.V1_FORMAT == "format not supported in v1"
    assert remedy.TRANSITIVE == "transitive dependency not pinned in requirements"


# Sandbox


def test_refresh_lock_strips_index_lines_and_moves_pip_conf(tmp_path: Path) -> None:
    """Index options leave every requirements file, pip.conf moves aside; findings name the host only."""
    root = tmp_path / "work"
    (root / "api").mkdir(parents=True)
    (root / "requirements.txt").write_text(
        "-i https://u:pw9@idx.example.invalid/simple\nsix==1.10.0\n--trusted-host idx.example.invalid\n",
        encoding="utf-8",
    )
    (root / "api" / "requirements.txt").write_bytes(b"--no-index\r\nattrs==19.1.0\r\n")
    (root / "svc").mkdir()
    (root / "svc" / "requirements.txt").write_bytes(b"click==8.1.7\n")
    (root / "pip.conf").write_text(
        "[global]\nindex-url = https://mirror.example.invalid/simple\n", encoding="utf-8"
    )
    ctx = Ctx(None, CFG, None, root)  # type: ignore[arg-type]
    relock = py_sandbox.refresh_lock(ctx, ["svc/requirements.txt"])
    assert relock.status == "ok" and relock.files == ["api/requirements.txt", "requirements.txt"]
    assert (root / "requirements.txt").read_text(encoding="utf-8") == "six==1.10.0\n"
    # Line endings kept byte for byte: the set stores these files as is.
    assert (root / "api" / "requirements.txt").read_bytes() == b"attrs==19.1.0\r\n"
    assert not (root / "pip.conf").exists()
    assert relock.findings == [
        "pip.conf moved aside: pip.conf (index mirror.example.invalid)",
        "index option stripped: api/requirements.txt:1",
        "index option stripped: requirements.txt:1 (index idx.example.invalid)",
        "index option stripped: requirements.txt:3 (index idx.example.invalid)",
    ]
    assert "pw9" not in json.dumps(relock.model_dump())


def test_test_plans_install_flags_and_pytest(tmp_path: Path) -> None:
    """Per folder: pip --isolated --user, configured index, wheels only with scripts off; pytest if listed."""
    root = tmp_path / "work"
    (root / "svc").mkdir(parents=True)
    (root / "requirements.txt").write_text("six==1.10.0\n", encoding="utf-8")
    (root / "requirements-dev.txt").write_text("pytest==8.3.0\n", encoding="utf-8")
    (root / "svc" / "requirements.txt").write_text("attrs==19.1.0\n", encoding="utf-8")
    (root / ".venv" / "lib").mkdir(parents=True)
    (root / ".venv" / "lib" / "requirements.txt").write_text("x==1\n", encoding="utf-8")
    ctx = Ctx(None, CFG, None, root)  # type: ignore[arg-type]
    plans = py_sandbox.test_plans(ctx)
    assert [p.workdir for p in plans] == ["", "svc"]
    top, svc = plans
    index = CFG["registries"]["pypi"] + "simple"
    assert top.image == "python" and top.build is None
    assert top.install == (
        "python", "-m", "pip", "install", "--user", "--isolated", "--no-input", "--disable-pip-version-check",
        "--no-cache-dir", "--index-url", index, "--only-binary", ":all:",
        "-r", "requirements-dev.txt", "-r", "requirements.txt",
    )  # fmt: skip
    assert top.test == ("python", "-m", "pytest", "-q", "-p", "no:cacheprovider")
    assert svc.test is None and svc.no_test == py_sandbox.NO_PYTEST
    assert dict(top.env)["PYTHONUSERBASE"].startswith("/tmp")  # noqa: S108


def test_test_plans_prefer_wheels_when_scripts_allowed(tmp_path: Path) -> None:
    """[sandbox] scripts = true swaps --only-binary :all: for --prefer-binary (wheels preferred, Task 5)."""
    root = tmp_path / "work"
    root.mkdir()
    (root / "requirements.txt").write_text("six==1.10.0\n", encoding="utf-8")
    cfg = json.loads(json.dumps(CFG))
    cfg["sandbox"]["scripts"] = True
    (plan,) = py_sandbox.test_plans(Ctx(None, cfg, None, root))  # type: ignore[arg-type]
    assert "--prefer-binary" in plan.install and "--only-binary" not in plan.install
