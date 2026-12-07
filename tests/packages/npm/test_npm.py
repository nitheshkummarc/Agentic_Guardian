"""npm plugin hooks against known answers: inventory, signals, build files, leaks, registry, reachability."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from guardian.core import config, evidence, fetch, plugins, workspace
from guardian.core.base import ToolRefused
from guardian.core.context import Ctx
from guardian.core.models import S2Result
from guardian.packages.npm import build_files, inventory, leaks, reachability, registry, signals
from guardian.steps import s1_intake, s2_inventory
from tests.fixtures import build

REAL = plugins.discover()
NPM = REAL.plugins["npm"]
CFG = config.load()
EXP = build.expected("npm-app")
REGISTRY = workspace.ROOT / "tests" / "fixtures" / "registry" / "npm"
FIXTURES = workspace.ROOT / "tests" / "fixtures" / "repos"


def registry_transport(seen: list[str], fail: bool = False) -> httpx.MockTransport:
    """Answer registry.npmjs.org/<name>/<version> from the recorded files; record every URL asked for."""

    def answer(request: httpx.Request) -> httpx.Response:
        """Serve the recorded version document, or 404."""
        seen.append(str(request.url))
        name, _, version = request.url.path.strip("/").rpartition("/")
        path = REGISTRY / f"{name.replace('%2F', '__').replace('/', '__')}@{version}.json"
        if fail or not path.is_file():
            return httpx.Response(404)
        return httpx.Response(200, content=path.read_bytes())

    return httpx.MockTransport(answer)


def make_ctx(tmp: Path, name: str, transport: httpx.BaseTransport | None = None) -> Ctx:
    """Build a fixture, run s1 and s2 with the real plugins, return a Ctx on the run."""
    repo = build.build(name, tmp / "fixtures" / name)
    run, _ = s1_intake.intake(str(repo), consent_by="Tester", cfg=CFG, runs_dir=tmp / "runs", registry=REAL)
    s2_inventory.inventory(run, CFG, REAL)
    store = evidence.Store(run.root / "evidence.jsonl")
    return Ctx(run, CFG, store, run.root / "src", tmp / "fetch", transport)


@pytest.fixture(scope="module")
def npm_app(tmp_path_factory: pytest.TempPathFactory) -> Ctx:
    """npm-app through s1 and s2 with the npm plugin; registry answers from recorded files."""
    return make_ctx(tmp_path_factory.mktemp("npm"), "npm-app", registry_transport([]))


def s2(ctx: Ctx) -> S2Result:
    """Return the run's steps/s2.json."""
    return ctx.run.read_step("s2", S2Result)


# Inventory


def test_lock_lines_equal_known_answers() -> None:
    """key_lines finds each packages[...] entry on the line tests/expected/npm-app.toml names."""
    text = (FIXTURES / "npm-app" / "package-lock.json").read_text(encoding="utf-8")
    lines = inventory.key_lines(text)
    for c in EXP["components"]:
        name = c["purl"].split("/", 1)[1].rsplit("@", 1)[0]
        assert lines[("packages", f"node_modules/{name}")] == c["lock_line"], c["purl"]


def test_key_lines_ignores_braces_and_quotes_inside_strings() -> None:
    """A string holding braces, colons and escaped quotes does not shift key paths or lines."""
    text = '{\n  "a": "x{\\"b\\": [1]}",\n  "c": {\n    "d": [\n      {"e": 1}\n    ],\n    "f": 2\n  }\n}\n'
    assert inventory.key_lines(text) == {
        ("a",): 2,
        ("c",): 3,
        ("c", "d"): 4,
        ("c", "d", "e"): 5,
        ("c", "f"): 7,
    }
    assert inventory.key_lines('{"a": "\\"", "b": 1}') == {("a",): 1, ("b",): 1}  # escaped quote


def test_direct_and_dev_equal_known_answers(npm_app: Ctx) -> None:
    """direct, dev and lock lines on every npm-app component match tests/expected/npm-app.toml."""
    comps = {c.purl: c for c in s2(npm_app).components}
    for c in EXP["components"]:
        got = comps[c["purl"]]
        assert (got.direct, got.dev, got.lines) == (
            c["direct"],
            c["dev"],
            {"package-lock.json": c["lock_line"]},
        )
        assert "npm" in got.found_by and "syft" in got.found_by
        assert ("package.json" in got.locations) == c["direct"]  # declared there (B-035)


def test_direct_two_paths_manifest_and_lockfile_root_agree() -> None:
    """Direct names from package.json equal those from the lockfile root entry (two independent paths)."""
    manifest = json.loads((FIXTURES / "npm-app" / "package.json").read_text(encoding="utf-8"))
    lock = inventory.parse(
        "package-lock.json", (FIXTURES / "npm-app" / "package-lock.json").read_text(encoding="utf-8"), None
    )
    assert inventory.root_deps({"dependencies": {"x": "1"}, "devDependencies": {"x": "1"}}) == {"x": False}
    assert (
        inventory.root_deps(manifest)
        == lock.root_deps
        == {"debug": False, "lodahs": False, "lodash": False, "minimist": False, "is-number": True}
    )


def test_edges_equal_known_answers_including_the_dev_root_edge(npm_app: Ctx) -> None:
    """Plugin edges equal the expected edges; the root -> devDependency edge Syft misses is added (B-028)."""
    res = s2(npm_app)
    want = {(e["from"], e["to"]) for e in EXP["edges"]}
    assert {(e.src, e.dst) for e in res.edges} == want
    dev_root = next(e for e in res.edges if e.dst == "pkg:npm/is-number@7.0.0")
    assert dev_root.source == "npm"
    assert {e.source for e in res.edges} == {"npm"}  # Syft edges from lockfile packages replaced (B-037)
    assert res.gaps == [] and res.plugin_errors == []


def test_v1_lockfile_nested_paths_resolve_to_the_nearest_copy() -> None:
    """v1 nested dependencies: a nested ms@2.1.0 serves its parent, the top-level ms@2.0.0 everyone else."""
    text = json.dumps(
        {
            "name": "v1",
            "version": "1.0.0",
            "lockfileVersion": 1,
            "dependencies": {
                "a": {
                    "version": "1.0.0",
                    "requires": {"ms": "^2.1.0"},
                    "dependencies": {"ms": {"version": "2.1.0"}, "b": {"version": "2.0.0"}},
                },
                "b": {"version": "1.0.0", "dev": True, "requires": {"ms": "2.0.0"}},
                "ms": {"version": "2.0.0"},
            },
        },
        indent=2,
    )
    lock = inventory.parse(
        "package-lock.json", text, {"dependencies": {"a": "1"}, "devDependencies": {"b": "1"}}
    )
    assert inventory.resolve(lock, "node_modules/a", "ms").version == "2.1.0"  # type: ignore[union-attr]
    assert inventory.resolve(lock, "node_modules/b", "ms").version == "2.0.0"  # type: ignore[union-attr]
    got = inventory.build([lock], [], {"package-lock.json": "E1"})
    edges = {(e.src, e.dst) for e in got.edges}
    assert ("pkg:npm/a@1.0.0", "pkg:npm/ms@2.1.0") in edges and (
        "pkg:npm/b@1.0.0",
        "pkg:npm/ms@2.0.0",
    ) in edges
    comps = {c.purl: c for c in got.components}
    assert comps["pkg:npm/b@1.0.0"].dev is True and comps["pkg:npm/b@1.0.0"].direct is True
    assert comps["pkg:npm/ms@2.1.0"].direct is False
    assert comps["pkg:npm/b@2.0.0"].direct is False  # nested copy of a direct name is not direct
    assert comps["pkg:npm/ms@2.1.0"].lines == {"package-lock.json": 12}  # line 12 of the indent=2 dump


def test_workspace_member_links_resolve_and_missing_deps_are_gaps() -> None:
    """A workspace link resolves to its member; a required dependency the lockfile lacks is a gap."""
    doc = {
        "name": "mono",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {
                "name": "mono",
                "version": "1.0.0",
                "workspaces": ["packages/*"],
                "dependencies": {"lib": "*"},
            },
            "packages/lib": {"name": "lib", "version": "0.1.0", "dependencies": {"left": "1", "gone": "1"}},
            "node_modules/lib": {"resolved": "packages/lib", "link": True},
            "node_modules/left": {"version": "1.0.0"},
        },
    }
    lock = inventory.parse("package-lock.json", json.dumps(doc, indent=2), None)
    got = inventory.build([lock], [], {"package-lock.json": "E1"})
    edges = {(e.src, e.dst) for e in got.edges}
    assert ("pkg:npm/mono@1.0.0", "pkg:npm/lib@0.1.0") in edges
    assert ("pkg:npm/lib@0.1.0", "pkg:npm/left@1.0.0") in edges
    assert {comp.purl: comp.direct for comp in got.components}["pkg:npm/left@1.0.0"] is True
    assert [(g.entry, g.reason) for g in got.gaps] == [("lib@0.1.0 -> gone", "dependency not in lockfile")]


def test_installed_copies_are_not_routed() -> None:
    """package.json under node_modules is an installed copy, not a project manifest."""
    assert NPM.kind_of("node_modules/x/package.json") is None
    assert NPM.kind_of("web/node_modules/@s/y/package-lock.json") is None
    assert NPM.kind_of("web/package.json") == "manifest" and NPM.kind_of("npm-shrinkwrap.json") == "lockfile"


# Signals


def test_signals_equal_known_answers(npm_app: Ctx) -> None:
    """Typosquat, install script, non-registry source, integrity mismatch and weak hash land as expected."""
    got = NPM.signals(npm_app, s2(npm_app).components)
    have = {(s.rule, s.purl, s.line) for s in got.signals}
    want = {(s["rule"], s.get("purl"), s["line"]) for s in EXP["signals"]}
    assert have == want
    assert all(s.target == "package" and s.evidence for s in got.signals)
    weak = next(s for s in got.signals if s.rule == "npm-weak-integrity")
    assert weak.detail == "1 entries: is-number"
    lodahs = next(s for s in got.signals if s.rule == "npm-typosquat")
    assert "lodash" in lodahs.detail and lodahs.dev is False


def test_integrity_verdicts_equal_known_answers(tmp_path: Path, npm_app: Ctx) -> None:
    """Per-entry counts match [integrity] in npm-app.toml; nothing is left unchecked."""
    got = NPM.signals(npm_app, s2(npm_app).components)
    exp = EXP["integrity"]
    assert got.counts["integrity_match"] == len(exp["match"])
    assert got.counts["integrity_weak"] == len(exp["weak"])
    assert got.counts["integrity_mismatch"] == len(exp["mismatch"])
    assert got.counts["integrity_skipped_source"] == len(exp["skipped_source"])
    assert got.counts["integrity_not_checked"] == 0 and got.notes == []


def test_never_requests_a_lockfile_resolved_url(tmp_path: Path) -> None:
    """Only registry metadata URLs are asked for; no resolved tarball and no .invalid host (D18)."""
    seen: list[str] = []
    ctx = make_ctx(tmp_path, "npm-app", registry_transport(seen))
    NPM.signals(ctx, s2(ctx).components)
    assert sorted(seen) == [
        f"https://registry.npmjs.org/{n}"
        for n in ("debug/2.6.8", "is-number/7.0.0", "lodash/4.17.4", "minimist/1.2.0", "ms/2.0.0")
    ]


def test_registry_failure_is_not_checked_never_clean(tmp_path: Path) -> None:
    """With the registry down, no integrity verdict is made and the count and note say so."""
    ctx = make_ctx(tmp_path, "npm-app", registry_transport([], fail=True))
    got = NPM.signals(ctx, s2(ctx).components)
    assert got.counts["integrity_not_checked"] == 5 and got.counts["integrity_match"] == 0
    assert "npm-integrity-mismatch" not in {s.rule for s in got.signals}
    assert got.notes == ["integrity not checked for 5 entries: registry query failed"]


def test_private_names_are_never_sent_to_the_registry(tmp_path: Path) -> None:
    """D63: project name, workspace members, .npmrc scopes and private-registry entries are never sent."""
    src = tmp_path / "src"
    src.mkdir()
    (src / ".npmrc").write_text("@corp:registry=https://npm.corp.invalid/\n", encoding="utf-8")
    entry = {"version": "1.0.0", "integrity": "sha512-" + "A" * 86 + "=="}
    pub = "https://registry.npmjs.org/x/-/x-1.0.0.tgz"
    doc = {
        "name": "secret-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "secret-app", "version": "1.0.0"},
            "packages/inner-tool": {"name": "inner-tool", "version": "1.0.0"},
            "node_modules/secret-app": {**entry, "resolved": pub},
            "node_modules/inner-tool": {**entry, "resolved": pub},
            "node_modules/@corp/billing": {**entry, "resolved": pub},
            "node_modules/house-lib": {
                **entry,
                "resolved": "https://npm.private.invalid/house-lib-1.0.0.tgz",
            },
            "node_modules/public-pkg": {**entry, "resolved": pub},
            "node_modules/no-origin": dict(entry),
        },
    }
    lock = inventory.parse("package-lock.json", json.dumps(doc), None)
    cfg = {**CFG, "plugin_settings": {"npm": {"private_registries": ["https://npm.private.invalid/"]}}}
    seen: list[str] = []
    ctx = Ctx(
        None, cfg, evidence.Store(tmp_path / "ev.jsonl"), src, tmp_path / "fetch", registry_transport(seen)
    )  # type: ignore[arg-type]
    got = signals.signals(ctx, [lock], [], NPM.archive_ref)
    assert seen == ["https://registry.npmjs.org/public-pkg/1.0.0"]
    assert got.counts["integrity_skipped_private"] == 5  # incl. no-origin: no resolved URL
    assert "npm-non-registry-source" not in {s.rule for s in got.signals}  # opted-in private registry


def test_typosquat_distance_rules() -> None:
    """One adjacent swap from a popular name is flagged; popular and very short names are not."""
    assert signals.distance("lodahs", "lodash", 2) == 1
    assert signals.distance("expresss", "express", 2) == 1
    assert "lodash" in signals.lookalikes("lodahs", 2)
    assert "express" in signals.lookalikes("expresss", 2)  # one character longer than the popular name
    assert signals.lookalikes("colors", 2) == []  # popular itself, though "color" is one edit away
    assert signals.lookalikes("ab", 2) == []  # below min_length
    assert all(signals.distance("expres", p, 1) <= 1 for p in signals.lookalikes("expres", 2))


@pytest.mark.parametrize(
    ("mine", "theirs", "flagged"),
    [
        ("2012-05-07T19:52:34.553Z", "2016-03-01T10:00:00.000Z", False),  # older than the popular name
        ("2017-07-19T12:00:00.000Z", "2010-12-29T19:38:25.450Z", True),  # published after it
        (None, "2010-12-29T19:38:25.450Z", True),  # unknown date keeps the signal
        ("2012-05-07T19:52:34.553Z", None, True),  # popular name's date unknown: kept
    ],
)
def test_typosquat_needs_a_name_published_after_the_popular_one(
    tmp_path: Path, mine: str | None, theirs: str | None, flagged: bool
) -> None:
    """A public lookalike published before the popular name is counted and noted, not flagged."""
    seen: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        """Serve a package document with time.created, or 404."""
        seen.append(str(request.url))
        name = request.url.path.strip("/")
        created = mine if name == "expresss" else theirs  # every popular lookalike gets theirs
        if created is None:
            return httpx.Response(404)
        return httpx.Response(200, json={"name": name, "time": {"created": created}})

    doc = {
        "name": "app",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "dependencies": {"expresss": "1.0.0"}},
            "node_modules/expresss": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/expresss/-/expresss-1.0.0.tgz",
            },
        },
    }
    lock = inventory.parse("package-lock.json", json.dumps(doc), None)
    ctx = Ctx(
        None,
        CFG,
        evidence.Store(tmp_path / "ev.jsonl"),
        tmp_path,
        tmp_path / "f",
        httpx.MockTransport(answer),
    )  # type: ignore[arg-type]
    got = signals.signals(ctx, [lock], [], NPM.archive_ref)
    assert ("npm-typosquat" in {s.rule for s in got.signals}) is flagged
    assert got.counts["typosquat_older_name"] == (not flagged)
    assert any("published before" in n for n in got.notes) is (not flagged)
    asked = {u.rsplit("/", 1)[1] for u in seen if u.count("/") == 3}
    assert asked <= {"expresss"} | set(signals.lookalikes("expresss", 2))  # D63: public names only


def test_install_script_signal_names_the_package(npm_app: Ctx) -> None:
    """hasInstallScript gives one signal per entry, on the entry's lockfile line."""
    got = [s for s in NPM.signals(npm_app, s2(npm_app).components).signals if s.rule == "npm-install-script"]
    assert [(s.detail, s.line, s.file) for s in got] == [("lodahs@1.0.0", 34, "package-lock.json")]


# Build files


def test_mixed_app_dockerfile_npm_install_is_flagged() -> None:
    """mixed-app Dockerfile line 5 'RUN npm install' is one npm-install-not-ci hit."""
    text = (FIXTURES / "mixed-app" / "Dockerfile").read_text(encoding="utf-8")
    assert build_files.install_lines(text) == [(5, "npm install")]


@pytest.mark.parametrize(
    ("line", "hit"),
    [
        ("RUN npm ci", False),
        ("RUN npm install -g npm@10", False),
        ("RUN npm install express", False),
        ("RUN cd web && npm i --omit=dev && npm test", True),
        ("      - run: npm install", True),
        ("# RUN npm install", False),
    ],
)
def test_install_command_cases(line: str, hit: bool) -> None:
    """Only a bare npm install or npm i is flagged; ci, global and named installs are not."""
    assert bool(build_files.install_lines(line)) is hit


def test_build_file_signal_carries_the_target(npm_app: Ctx) -> None:
    """The hook keeps the target s3 gives (ci or container) and cites evidence."""
    got = NPM.build_file_signals(
        npm_app, ".github/workflows/ci.yml", "jobs:\n  b:\n    steps:\n      - run: npm i\n", "ci"
    )
    assert [(s.rule, s.line, s.target) for s in got] == [("npm-install-not-ci", 4, "ci")] and got[0].evidence


# Leaks


def test_npmrc_token_is_found_and_never_stored(tmp_path: Path) -> None:
    """hostile-config .npmrc line 2: one secret with the npm_ prefix; the value is in no record."""
    ctx = make_ctx(tmp_path, "hostile-config")
    got = NPM.leaks(ctx, [".npmrc", "package.json"])
    assert [(k.rule, k.file, k.line, k.prefix, k.at_head) for k in got] == [
        ("npmrc-auth-token", ".npmrc", 2, "npm_", True)
    ]
    value = build.fake_secrets()["NPM_TOKEN"]
    assert value not in got[0].model_dump_json()
    assert value not in (ctx.run.root / "evidence.jsonl").read_text(encoding="utf-8")


def test_npmrc_env_reference_is_not_a_secret(tmp_path: Path) -> None:
    """${NPM_TOKEN} references and comments are not secrets."""
    (tmp_path / ".npmrc").write_text(
        "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n# _auth=abc\nregistry=https://x.invalid/\n",
        encoding="utf-8",
    )
    ctx = Ctx(None, CFG, evidence.Store(tmp_path / "ev.jsonl"), tmp_path)  # type: ignore[arg-type]
    assert leaks.leaks(ctx, [".npmrc"]) == []


# Registry


def test_archive_ref_reads_dist_and_encodes_scoped_names(tmp_path: Path) -> None:
    """Scoped names go as @scope%2Fname; hashes come from dist.integrity and dist.shasum."""
    seen: list[str] = []
    ctx = Ctx(
        None, CFG, evidence.Store(tmp_path / "ev.jsonl"), tmp_path, tmp_path / "f", registry_transport(seen)
    )  # type: ignore[arg-type]
    ref = registry.archive_ref(ctx, "@babel/code-frame", "7.0.0")
    doc = json.loads((REGISTRY / "@babel__code-frame@7.0.0.json").read_text(encoding="utf-8"))
    assert seen == ["https://registry.npmjs.org/@babel%2Fcode-frame/7.0.0"]
    assert ref.url == doc["dist"]["tarball"] and ref.hashes["sha1"] == doc["dist"]["shasum"]
    assert set(ref.hashes) == {"sha512", "sha1"}


def test_archive_ref_refuses_an_answer_for_another_package(tmp_path: Path) -> None:
    """A registry document whose name or version differs from the request is a FetchError."""
    body = (REGISTRY / "ms@2.0.0.json").read_bytes()
    t = httpx.MockTransport(lambda r: httpx.Response(200, content=body))
    ctx = Ctx(None, CFG, evidence.Store(tmp_path / "ev.jsonl"), tmp_path, tmp_path / "f", t)  # type: ignore[arg-type]
    with pytest.raises(fetch.FetchError):
        registry.archive_ref(ctx, "ms", "2.1.0")
    with pytest.raises(fetch.FetchError):
        registry.archive_ref(ctx, "mss", "2.0.0")


# Reachability


def test_reachability_equals_known_answers(npm_app: Ctx) -> None:
    """R1 for packages index.js requires, R0 for unimported direct ones, nothing for transitive ms."""
    got = NPM.reachability(npm_app, s2(npm_app).components)
    exp = EXP["reachability"]
    assert sorted(p for p, r in got.items() if r.level == "R1") == exp["R1"]
    assert sorted(p for p, r in got.items() if r.level == "R0") == exp["R0"]
    assert "pkg:npm/ms@2.0.0" not in got
    assert got["pkg:npm/lodash@4.17.4"].sites == ["index.js:1"] and got["pkg:npm/lodash@4.17.4"].evidence
    assert got["pkg:npm/debug@2.6.8"].sites == ["index.js:2"]


@pytest.mark.parametrize(
    ("spec", "pkg"),
    [
        ("lodash", "lodash"),
        ("lodash/fp", "lodash"),
        ("@babel/core/lib", "@babel/core"),
        ("./x", None),
        ("node:fs", None),
        ("/abs", None),
    ],
)
def test_package_of_specifiers(spec: str, pkg: str | None) -> None:
    """Module specifiers map to package names; relative, absolute and node: built-ins map to none."""
    assert reachability.package_of(spec) == pkg


def test_import_forms_and_skipped_folders(tmp_path: Path) -> None:
    """require, import, dynamic import and export-from count; node_modules and .min.js do not."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.ts").write_text(
        "import x from 'a1'\nimport 'a2'\nconst y = await import(\"a3\")\nexport { z } from 'a4'\n"
        "const w = require( 'a5' )\nimport {\n  q,\n} from '@s/a6/deep'\n",
        encoding="utf-8",
    )
    (tmp_path / "node_modules" / "dep").mkdir(parents=True)
    (tmp_path / "node_modules" / "dep" / "i.js").write_text("require('hidden1')", encoding="utf-8")
    (tmp_path / "vendor.min.js").write_text("require('hidden2')", encoding="utf-8")
    sites = reachability.import_sites(tmp_path)
    assert sites == {
        "a1": ["src/a.ts:1"],
        "a2": ["src/a.ts:2"],
        "a3": ["src/a.ts:3"],
        "a4": ["src/a.ts:4"],
        "a5": ["src/a.ts:5"],
        "@s/a6": ["src/a.ts:8"],
    }


def test_r1_goes_only_to_the_top_level_version(tmp_path: Path) -> None:
    """An app import loads node_modules/<name>; a nested other version of the name stays unknown."""
    from guardian.core.models import Component

    (tmp_path / "i.js").write_text("require('ms')\n", encoding="utf-8")
    ctx = Ctx(None, CFG, evidence.Store(tmp_path / "ev.jsonl"), tmp_path)  # type: ignore[arg-type]

    def comp(v: str) -> Component:
        """An ms component at version v."""
        return Component(
            purl=f"pkg:npm/ms@{v}", type="npm", name="ms", version=v, locations=[], found_by=[], evidence=[]
        )

    got = reachability.reachability(ctx, [comp("2.0.0"), comp("2.1.0")], {"ms": {"2.0.0"}})
    assert {p: r.level for p, r in got.items()} == {"pkg:npm/ms@2.0.0": "R1"}


def test_knowledge_and_popular_list_shape() -> None:
    """knowledge.md stays five to fifteen facts; popular.txt names its source (D62)."""
    root = workspace.ROOT / "guardian" / "packages" / "npm"
    facts = [
        ln for ln in (root / "knowledge.md").read_text(encoding="utf-8").splitlines() if ln.startswith("- ")
    ]
    assert 5 <= len(facts) <= 15
    head = (root / "data" / "popular.txt").read_text(encoding="utf-8").splitlines()[:3]
    assert "npm-high-impact 1.13.0" in head[1] and head[2].startswith("# Tarball integrity sha512-")
    assert len(signals.popular()) == 17338


def test_syft_edges_from_lockfile_packages_are_replaced(tmp_path: Path) -> None:
    """A Syft edge to a version the lockfile does not resolve is dropped for parsed packages (B-037)."""
    from guardian.core.models import Edge
    from guardian.steps.s2_inventory import Parsed

    real = s2_inventory.parse_syft
    wrong = Edge(src="pkg:npm/debug@2.6.8", dst="pkg:npm/lodash@4.17.4", source="syft")
    other = Edge(src="pkg:github/actions/checkout@v4", dst="pkg:npm/ms@2.0.0", source="syft")

    def parse(doc: Any, eid: str) -> Parsed:
        """Real parse plus one wrong npm edge and one edge from a package no plugin parsed."""
        got = real(doc, eid)
        extra = [c for c in got.components if c.purl == "pkg:npm/ms@2.0.0"]
        got.components.append(
            extra[0].model_copy(update={"purl": other.src, "type": "github", "name": "checkout"})
        )
        got.edges += [wrong, other]
        return got

    s2_inventory.parse_syft = parse  # type: ignore[assignment]
    try:
        ctx = make_ctx(tmp_path, "npm-app")
    finally:
        s2_inventory.parse_syft = real  # type: ignore[assignment]
    res = s2(ctx)
    pairs = {(e.src, e.dst) for e in res.edges}
    assert (wrong.src, wrong.dst) not in pairs and (other.src, other.dst) in pairs
    assert res.counts["syft_edges_replaced"] >= 1


# Agent tools


def test_agent_tools_find_imports_and_call_sites(tmp_path: Path) -> None:
    """find_imports lists import lines; find_call_sites follows require, named and namespace imports."""
    (tmp_path / "a.js").write_text(
        "const _ = require('lodash');\n_.merge(a, req.body);\nlodash.merge(b);\n", encoding="utf-8"
    )
    (tmp_path / "b.mjs").write_text(
        "import { merge as m, pick } from 'lodash';\nm(x);\npick(y);\nmerge(z);\n", encoding="utf-8"
    )
    (tmp_path / "c.js").write_text("const p = require('lodash'); p.pick(q);\n", encoding="utf-8")
    (tmp_path / "d.mjs").write_text("import * as lo from 'lodash';\nlo.merge(w);\n", encoding="utf-8")
    (tmp_path / "node_modules" / "lodash").mkdir(parents=True)
    (tmp_path / "node_modules" / "lodash" / "x.js").write_text(
        "const _ = require('lodash'); _.merge()\n", encoding="utf-8"
    )
    ctx = Ctx(None, CFG, evidence.Store(tmp_path / "ev.jsonl"), tmp_path)  # type: ignore[arg-type]
    tools = {t.name: t for t in NPM.agent_tools(ctx)}
    assert tools["find_imports"].run(ctx, {"package": "lodash"}).text == "a.js:1\nb.mjs:1\nc.js:1\nd.mjs:1"
    calls = tools["find_call_sites"].run(ctx, {"package": "lodash"}).text.splitlines()
    assert calls == [
        "a.js:2: _.merge(a, req.body);",
        "b.mjs:2: m(x);",
        "b.mjs:3: pick(y);",
        "c.js:1: const p = require('lodash'); p.pick(q);",
        "d.mjs:2: lo.merge(w);",
    ]
    with pytest.raises(ToolRefused):
        tools["find_imports"].run(ctx, {"package": "../etc"})


def _base_ctx(
    tmp: Path, versions: list[str], seen: list[str], base_lock: dict[str, Any] | None = None
) -> Ctx:
    """npm-app through s1 (routes package-lock.json); the registry lists ms versions; optional base lock."""
    repo = build.build("npm-app", tmp / "fixtures" / "npm-app")
    run, _ = s1_intake.intake(str(repo), consent_by="Tester", cfg=CFG, runs_dir=tmp / "runs", registry=REAL)
    src = run.root / "src"
    if base_lock is not None:
        (run.root / "base").mkdir()
        (run.root / "base" / "package-lock.json").write_text(json.dumps(base_lock), encoding="utf-8")

    def answer(request: httpx.Request) -> httpx.Response:
        """Serve the packument of ms."""
        seen.append(str(request.url))
        return httpx.Response(200, json={"name": "ms", "versions": dict.fromkeys(versions, {})})

    return Ctx(
        run, CFG, evidence.Store(run.root / "ev.jsonl"), src, tmp / "fetch", httpx.MockTransport(answer)
    )


def test_base_version_prefers_the_base_ref_lockfile(tmp_path: Path) -> None:
    """D75: the --base-ref lockfile's version, when it differs, is the base; the registry is not asked."""
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/ms": {"version": "2.0.0"}}}
    seen: list[str] = []
    ctx = _base_ctx(tmp_path, ["2.0.0", "2.1.0"], seen, lock)
    assert NPM.base_version(ctx, "ms", "2.1.0") == ("2.0.0", "version in the base ref (package-lock.json)")
    assert seen == []


def test_base_version_falls_back_to_the_release_before_in_version_order(tmp_path: Path) -> None:
    """Same version in the base ref: the highest version below, in version order, not text (1.10 > 1.9)."""
    lock = {"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/ms": {"version": "2.0.0"}}}
    seen: list[str] = []
    ctx = _base_ctx(tmp_path, ["1.9.0", "1.10.0", "2.0.0", "3.0.0"], seen, lock)
    assert NPM.base_version(ctx, "ms", "2.0.0") == ("1.10.0", "release published before it")
    assert seen == ["https://registry.npmjs.org/ms"]


def test_base_version_first_release_and_private_scope(tmp_path: Path) -> None:
    """The only version has no base; a private scope gets no base and no archive, and no request (D63)."""
    seen: list[str] = []
    ctx = _base_ctx(tmp_path / "a", ["1.0.0"], seen)
    assert NPM.base_version(ctx, "ms", "1.0.0") == (None, "no base version: first release")
    private = _base_ctx(tmp_path / "b", ["1.0.0", "2.0.0"], seen)
    (private.snapshot / ".npmrc").write_text("@corp:registry=https://npm.corp.invalid/\n", encoding="utf-8")
    got = NPM.base_version(private, "@corp/billing", "2.0.0")
    assert got == (None, "no base version: private scope, registry not queried")
    with pytest.raises(fetch.FetchError, match="private scope"):
        NPM.archive_ref(private, "@corp/billing", "2.0.0")
    assert seen == ["https://registry.npmjs.org/ms"]
