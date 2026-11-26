"""s1 intake: consent before any fetch, safe sources, snapshot, every manifest routed or recorded."""

import io
import json
import zipfile
from pathlib import Path

import pytest

from guardian.core import audit, config, plugins, safety, workspace
from guardian.core.models import S1Result
from guardian.steps import s1_intake
from tests.fixtures import build

TOY = '''
from guardian.core.base import PackageType


class Toy(PackageType):
    """Toy plugin that claims npm-style files for routing tests."""

    name = "{name}"
    purl_types = ("npm",)
    manifests = ("package.json",)
    lockfiles = ("package-lock.json",)
    priority = {priority}


PLUGIN = Toy()
'''


@pytest.fixture(scope="module")
def npm_app(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The npm-app fixture as a git repo."""
    return build.build("npm-app", tmp_path_factory.mktemp("src") / "npm-app")


def _registry(tmp_path: Path, *plugins_: tuple[str, int]) -> plugins.Registry:
    """Return a registry loaded from toy plugin folders (name, priority)."""
    root = tmp_path / "packages"
    for name, prio in plugins_:
        (root / name).mkdir(parents=True)
        (root / name / "__init__.py").write_text(TOY.format(name=name, priority=prio), encoding="utf-8")
    return plugins.discover(root)


def _intake(
    target: str, tmp_path: Path, reg: plugins.Registry | None = None, **kw: object
) -> tuple[workspace.Run, S1Result]:
    """Run s1 with test defaults."""
    return s1_intake.intake(
        target,
        consent_by=str(kw.pop("consent_by", "Tester")),
        cfg=config.load(),
        runs_dir=tmp_path / "runs",
        registry=reg or plugins.Registry(),
        **kw,  # type: ignore[arg-type]
    )


def test_consent_is_recorded_before_the_snapshot(npm_app: Path, tmp_path: Path) -> None:
    """The first audit event is consent; the snapshot event comes after it (stage check s1)."""
    run, _ = _intake(str(npm_app), tmp_path)
    events = [
        json.loads(line)["event"]["event"] for line in (run.root / "audit.jsonl").read_text().splitlines()
    ]
    assert events[:2] == ["consent", "snapshot"]
    assert audit.verify(run.root / "audit.jsonl") is None


def test_no_consent_fetches_nothing(npm_app: Path, tmp_path: Path) -> None:
    """A blank consent name stops intake before a run folder or snapshot exists."""
    with pytest.raises(safety.SafetyError):
        _intake(str(npm_app), tmp_path, consent_by=" ")
    assert not (tmp_path / "runs").exists()


@pytest.mark.parametrize(
    "target", ["https://evil.example/o/r", "http://github.com/o/r", "git@github.com:o/r.git"]
)
def test_disallowed_url_fetches_nothing(target: str, tmp_path: Path) -> None:
    """A URL outside the allow-list is refused before any run folder or network use."""
    with pytest.raises(safety.SafetyError):
        _intake(target, tmp_path)
    assert not (tmp_path / "runs").exists()


def test_missing_local_target_is_refused(tmp_path: Path) -> None:
    """A path that does not exist is an error before any run folder is made."""
    with pytest.raises(FileNotFoundError):
        _intake(str(tmp_path / "nope"), tmp_path)
    assert not (tmp_path / "runs").exists()


def test_git_folder_snapshot_and_result_file(npm_app: Path, tmp_path: Path) -> None:
    """A git folder target is snapshotted with its commit; steps/s1.json validates against S1Result."""
    run, res = _intake(str(npm_app), tmp_path)
    assert res.status == "ok"
    assert res.snapshot.commit == build._git(npm_app, "rev-parse", "HEAD")
    assert (run.root / "src" / "package.json").is_file()
    assert run.read_step("s1", S1Result) == res
    meta = json.loads((run.root / "run.json").read_text())
    assert meta["steps"]["s1"] == "ok"
    assert meta["created"].replace("-", "").replace(":", "").startswith(run.id[:15])  # created = run start


def test_every_manifest_is_routed_or_unsupported(npm_app: Path, tmp_path: Path) -> None:
    """With a plugin, its files are routed to it; with none, nothing is claimed and the note says so."""
    _, routed = _intake(str(npm_app), tmp_path / "a", _registry(tmp_path, ("toy", 10)))
    assert {(m.path, m.kind, m.plugin) for m in routed.manifests} == {
        ("package.json", "manifest", "toy"),
        ("package-lock.json", "lockfile", "toy"),
    }
    _, bare = _intake(str(npm_app), tmp_path / "b")
    assert bare.manifests == [] and any("no plugins" in n for n in bare.notes)


def test_conflict_is_recorded_not_raised(npm_app: Path, tmp_path: Path) -> None:
    """Two plugins at the same priority claiming a file are recorded as a conflict; the run continues."""
    _, res = _intake(str(npm_app), tmp_path, _registry(tmp_path, ("toy", 10), ("twin", 10)))
    assert res.status == "ok"
    assert {c.path for c in res.conflicts} == {"package.json", "package-lock.json"}
    assert all(m.path not in {"package.json", "package-lock.json"} for m in res.manifests)


def test_plugin_load_errors_are_carried(npm_app: Path, tmp_path: Path) -> None:
    """Plugins that failed to load appear in the s1 result."""
    root = tmp_path / "packages"
    (root / "broken").mkdir(parents=True)
    (root / "broken" / "__init__.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
    _, res = _intake(str(npm_app), tmp_path, plugins.discover(root))
    assert [e.plugin for e in res.plugin_errors] == ["broken"]


def test_ref_and_base_ref(tmp_path: Path) -> None:
    """--ref selects the snapshot commit; --base-ref adds a base snapshot for change rules."""
    repo = build.build("planted-secrets", tmp_path / ".cache-like" / "ps")
    first = build._git(repo, "rev-list", "--max-parents=0", "HEAD")
    head = build._git(repo, "rev-parse", "HEAD")
    run, res = _intake(str(repo), tmp_path, ref=head, base_ref=first)
    assert res.source.ref == head and res.snapshot.commit == head
    assert res.base_snapshot is not None and res.base_snapshot.commit == first
    assert (run.root / "base" / "app" / "settings.py").is_file()


def test_zip_target(tmp_path: Path) -> None:
    """A zip target is unpacked safely and snapshotted without history."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("proj/package.json", '{"name": "z"}')
    archive = tmp_path / "proj.zip"
    archive.write_bytes(buf.getvalue())
    run, res = _intake(str(archive), tmp_path)
    assert res.source.kind == "zip" and res.snapshot is not None
    assert (res.snapshot.commit, res.snapshot.history) == (None, "none")
    assert any("history not scanned" in n for n in res.notes)
    assert (run.root / "src" / "proj" / "package.json").is_file()


def test_zip_over_size_cap_fails_safely(tmp_path: Path) -> None:
    """A zip over [sources] max_mb is refused; the step is failed with the reason."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("big.bin", b"0" * (2 * 1024 * 1024))
    archive = tmp_path / "big.zip"
    archive.write_bytes(buf.getvalue())
    cfg = config.load()
    cfg["sources"]["max_mb"] = 1
    run, res = s1_intake.intake(
        str(archive), consent_by="Tester", cfg=cfg, runs_dir=tmp_path / "runs", registry=plugins.Registry()
    )
    assert res.status == "failed" and any("size" in n for n in res.notes)
    assert run.read_step("s1", S1Result).status == "failed"
    assert json.loads((run.root / "run.json").read_text())["steps"]["s1"] == "failed"


def test_plain_folder_target(tmp_path: Path) -> None:
    """A folder without git is copied; commit unknown and history 'none' are recorded, never guessed."""
    src = tmp_path / "plain"
    src.mkdir()
    (src / "requirements.txt").write_text("x==1\n", encoding="utf-8")
    _, res = _intake(str(src), tmp_path)
    assert (res.source.kind, res.snapshot.commit, res.snapshot.history) == ("folder", None, "none")
