"""Tests for core/gitops.py: snapshot clones (history, ref, shallow, plain folder) and scan clones."""

from pathlib import Path

import pytest

from guardian.core import gitops, proc
from tests.fixtures import build


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The planted-secrets fixture (4 commits), built once."""
    return build.build("planted-secrets", tmp_path_factory.mktemp("src") / "planted-secrets")


def test_full_history_snapshot(repo: Path, tmp_path: Path) -> None:
    """A full snapshot has every commit and checks out HEAD."""
    snap = gitops.snapshot(str(repo), tmp_path / "snap", ref=None, full_history=True)
    assert snap.history == "full"
    assert snap.commit == build._git(repo, "rev-parse", "HEAD")
    assert build._git(tmp_path / "snap", "rev-list", "--count", "HEAD") == "4"


def test_snapshot_at_a_ref(repo: Path, tmp_path: Path) -> None:
    """A ref given on the command line is checked out (detached) and recorded."""
    first = build._git(repo, "rev-list", "--max-parents=0", "HEAD")
    snap = gitops.snapshot(str(repo), tmp_path / "snap", ref=first, full_history=True)
    assert snap.commit == first
    assert (tmp_path / "snap" / "app" / "settings.py").is_file()
    assert not (tmp_path / "snap" / ".env").exists()


def test_shallow_snapshot_reports_history_not_scanned(repo: Path, tmp_path: Path) -> None:
    """Without history the clone has one commit and says so."""
    snap = gitops.snapshot(str(repo), tmp_path / "snap", ref=None, full_history=False)
    assert snap.history == "shallow"
    assert build._git(tmp_path / "snap", "rev-list", "--count", "HEAD") == "1"


def test_plain_folder_is_copied_without_history(tmp_path: Path) -> None:
    """A folder that is not a git repo is copied; history is 'none' and commit unknown."""
    src = tmp_path / "plain"
    (src / "sub").mkdir(parents=True)
    (src / "sub" / "a.txt").write_text("a", encoding="utf-8")
    snap = gitops.snapshot(str(src), tmp_path / "snap", ref=None, full_history=True)
    assert (snap.history, snap.commit) == ("none", None)
    assert (tmp_path / "snap" / "sub" / "a.txt").read_text(encoding="utf-8") == "a"


def test_unknown_ref_is_an_error(repo: Path, tmp_path: Path) -> None:
    """A ref that does not exist stops the snapshot with a clear error."""
    with pytest.raises(gitops.GitError, match="nope"):
        gitops.snapshot(str(repo), tmp_path / "snap", ref="nope", full_history=True)


def test_ref_cannot_be_an_option(repo: Path, tmp_path: Path) -> None:
    """A ref that starts with '-' is refused, so it is never read as a git option."""
    with pytest.raises(gitops.GitError, match="invalid ref"):
        gitops.snapshot(str(repo), tmp_path / "snap", ref="--upload-pack=x", full_history=True)


def test_scan_clone_has_no_working_files(repo: Path, tmp_path: Path) -> None:
    """The scan clone shares objects, checks out nothing and sits at the snapshot commit (D41)."""
    snap = gitops.snapshot(str(repo), tmp_path / "snap", ref=None, full_history=True)
    scan = gitops.scan_clone(tmp_path / "snap", tmp_path / "scan")
    assert sorted(p.name for p in scan.iterdir()) == [".git"]
    assert build._git(scan, "rev-parse", "HEAD") == snap.commit


def test_repo_symlink_becomes_a_plain_file(tmp_path: Path) -> None:
    """A symlink committed in the repo is checked out as a text file, never followed out of the snapshot."""
    src = tmp_path / "src"
    src.mkdir()
    build._git(src, "init", "-q", "-b", "main")
    target = tmp_path / "target.txt"
    target.write_text("outside", encoding="utf-8")
    (src / "pointer.txt").write_text(str(target), encoding="utf-8")
    blob = build._git(src, "hash-object", "-w", "pointer.txt")
    (src / "pointer.txt").unlink()
    build._git(src, "update-index", "--add", "--cacheinfo", f"120000,{blob},link")
    build._git(src, "commit", "-q", "-m", "add symlink")
    gitops.snapshot(str(src), tmp_path / "snap", ref=None, full_history=True)
    link = tmp_path / "snap" / "link"
    assert not link.is_symlink()
    assert link.read_text(encoding="utf-8") == str(target)


def test_clone_keeps_symlinks_off_in_the_snapshot(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """core.symlinks=false is a clone option, written into the snapshot for later checkouts (B-013)."""
    calls: list[list[str]] = []

    def record(argv: list[str], **kwargs: object) -> proc.ProcResult:
        """Record git argv and answer like a successful clone."""
        calls.append(list(argv))
        return proc.ProcResult(tuple(argv), 0, b"abc", "", 0.0)

    monkeypatch.setattr(gitops.proc, "run", record)
    gitops.snapshot("https://github.com/owner/repo", tmp_path / "snap", ref=None, full_history=True)
    clone = calls[0]
    at = clone.index("clone")
    assert clone[at + 1 :].count("core.symlinks=false") == 1
    assert "core.symlinks=false" not in clone[:at]
