"""Snapshot clones of the target (history optional) and no-checkout scan clones (D41)."""

import shutil
from pathlib import Path

from guardian.core import proc
from guardian.core.models import Snapshot

TIMEOUT_S = 900
# clone -c writes into the new repo's config, so later checkouts keep it too (B-013): symlinks
# become plain files that no scanner follows out of the snapshot.
_CLONE = ["clone", "-q", "--no-recurse-submodules", "-c", "core.symlinks=false", "-c", "core.autocrlf=false"]


class GitError(RuntimeError):
    """A git command failed or was given an unsafe argument."""


def _git(*args: str, cwd_repo: Path | None = None) -> str:
    """Run git through core/proc.py (optionally -C cwd_repo) and return stdout; raise GitError on failure."""
    exe = shutil.which("git")
    if exe is None:
        raise GitError("git not found on PATH")
    argv = [exe, *(["-C", str(cwd_repo)] if cwd_repo else []), *args]
    res = proc.run(argv, timeout_s=TIMEOUT_S)
    if res.exit_code != 0:
        raise GitError(f"git {' '.join(args[:3])} failed: {(res.stderr or res.error).strip()[:300]}")
    return res.stdout.decode("utf-8", errors="replace").strip()


def snapshot(source: str, dest: Path, *, ref: str | None, full_history: bool) -> Snapshot:
    """Copy source (https URL, git folder or plain folder) to dest at ref; return commit and history depth."""
    if ref is not None and (not ref or ref.startswith("-")):
        raise GitError(f"invalid ref: {ref!r}")
    src = Path(source)
    if not source.startswith("https://") and not (src / ".git").exists():
        return _copy_folder(src, dest)
    # --depth is ignored for plain local paths; a file:// URL makes it apply.
    origin = source if source.startswith("https://") else src.resolve().as_uri()
    _git(*_CLONE, *([] if full_history else ["--depth", "1"]), "--", origin, str(dest))
    if ref is not None:
        if not full_history:
            _git("fetch", "-q", "--depth", "1", "origin", ref, cwd_repo=dest)
            ref = "FETCH_HEAD"
        _git("checkout", "-q", "--detach", ref, cwd_repo=dest)
    commit = _git("rev-parse", "HEAD", cwd_repo=dest)
    return Snapshot(commit=commit, history="full" if full_history else "shallow")


def _copy_folder(src: Path, dest: Path) -> Snapshot:
    """Copy a plain folder without following or copying symlinks; record what was skipped."""
    if not src.is_dir():
        raise GitError(f"source is not a folder: {src}")
    skipped: list[str] = []

    def ignore(folder: str, names: list[str]) -> set[str]:
        """Skip symlinks, remembering each one."""
        out = set()
        for n in names:
            p = Path(folder) / n
            if p.is_symlink():
                skipped.append(p.relative_to(src).as_posix())
                out.add(n)
        return out

    shutil.copytree(src, dest, symlinks=False, ignore=ignore)
    return Snapshot(commit=None, history="none", skipped=sorted(skipped))


def scan_clone(snapshot_dir: Path, dest: Path) -> Path:
    """Make a no-checkout clone sharing snapshot_dir's objects: no working files, same HEAD."""
    _git("clone", "-q", "--no-checkout", "--shared", "--", str(snapshot_dir), str(dest))
    return dest


def head_tree(src: Path, dest: Path) -> Path:
    """Make a HEAD tree of src without its root .gitleaksignore (D41): sparse checkout, or a filtered copy."""
    if (src / ".git").exists():
        _git(*_CLONE, "--no-checkout", "--shared", "--", str(src), str(dest))
        _git("sparse-checkout", "set", "--no-cone", "/*", "!/.gitleaksignore", cwd_repo=dest)
        _git("checkout", "-q", cwd_repo=dest)
        return dest
    shutil.copytree(
        src, dest, symlinks=False, ignore=lambda d, names: {".gitleaksignore"} if Path(d) == src else set()
    )
    return dest


def commit_count(repo: Path) -> int:
    """Return the number of commits reachable from HEAD."""
    return int(_git("rev-list", "--count", "HEAD", cwd_repo=repo))


def tracked_paths(repo: Path) -> list[str]:
    """Return the files tracked at HEAD, as git spells them."""
    return [p for p in _git("-c", "core.quotepath=false", "ls-files", cwd_repo=repo).splitlines() if p]


def added_paths(repo: Path) -> set[str]:
    """Return every path ever added in the history of HEAD."""
    out = _git(
        "-c", "core.quotepath=false", "log", "--format=", "--name-only", "--diff-filter=A", cwd_repo=repo
    )
    return {p for p in out.splitlines() if p}


def show_head(repo: Path, path: str) -> str | None:
    """Return the text of path at HEAD, or None when HEAD does not have it."""
    try:
        return _git("show", f"HEAD:{path}", cwd_repo=repo)
    except GitError:
        return None
