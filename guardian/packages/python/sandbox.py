"""Python sandbox: pip config moved aside, index options stripped, pip install --user, offline pytest."""

import os
import re
import shutil
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

from guardian.core.base import SandboxPlan
from guardian.core.context import Ctx
from guardian.core.models import Relock
from guardian.packages.python import detect, inventory

IMAGE = "python"
PIP_CONFIGS = ("pip.conf", "pip.ini")
INDEX_OPTION = re.compile(
    r"^\s*(?:-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host|--no-index)(?=[\s=]|$)"
)
CONFIG_INDEX = re.compile(r"^\s*(?:index-url|extra-index-url)\s*[=:]\s*(\S+)", re.MULTILINE)
HOST = re.compile(r"://(?:[^\s/@]*@)?([^\s/:?#]+)|--trusted-host[\s=]+(\S+)")
NO_RELOCK = "requirements pins are edited in place; no lockfile to regenerate"
NO_PYTEST = "pytest is not in the requirements files"
# Container paths on its tmpfs; the root filesystem is read-only.
ENV = (("HOME", "/tmp"), ("PYTHONUSERBASE", "/tmp/.local"), ("PYTHONDONTWRITEBYTECODE", "1"))  # noqa: S108


def _walk(root: Path) -> list[str]:
    """Return project files under root, skipping .git and installed-package folders."""
    out = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != ".git" and d not in detect.INSTALLED)
        out += [(Path(folder) / n).relative_to(root).as_posix() for n in sorted(names)]
    return out


def _hosts(text: str) -> str:
    """Return ' (index host, ...)' for the URLs or trusted hosts in text, never their credentials."""
    hosts = sorted({a or b for a, b in HOST.findall(text)})
    return f" (index {', '.join(hosts)})" if hosts else ""


def move_pip_config(root: Path) -> list[str]:
    """Move every pip.conf and pip.ini under root out of the tree; return findings naming each index host."""
    aside = root.parent / f"{root.name}-pipconf"
    found = []
    for rel in (r for r in _walk(root) if r.rsplit("/", 1)[-1] in PIP_CONFIGS):
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        found.append(
            f"{rel.rsplit('/', 1)[-1]} moved aside: {rel}" + _hosts(" ".join(CONFIG_INDEX.findall(text)))
        )
        (aside / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.move(root / rel, aside / rel)
    return found


def requirement_files(root: Path) -> list[str]:
    """Return every requirements file under root and each file they include with -r."""
    seen: set[str] = set()
    for rel in (r for r in _walk(root) if detect.is_requirements(r)):
        inventory.requirements(root, rel, seen)
    return sorted(seen)


def strip_index_options(root: Path) -> tuple[list[str], list[str]]:
    """Remove index and find-links lines from every requirements file; return changed files and findings."""
    changed, found = [], []
    for rel in requirement_files(root):
        # Bytes decoded as is: CRLF files keep their line endings.
        lines = (root / rel).read_bytes().decode("utf-8", errors="replace").splitlines(keepends=True)
        kept = []
        for n, line in enumerate(lines, 1):
            if INDEX_OPTION.match(line):
                found.append(f"index option stripped: {rel}:{n}" + _hosts(line))
            else:
                kept.append(line)
        if len(kept) != len(lines):
            (root / rel).write_text("".join(kept), encoding="utf-8", newline="")
            changed.append(rel)
    return changed, found


def refresh_lock(ctx: Ctx, changed: list[str]) -> Relock:
    """No relock: pins are the lock; pip config moved aside and index options stripped in the set's copy."""
    found = move_pip_config(ctx.snapshot)
    files, stripped = strip_index_options(ctx.snapshot)
    return Relock(status="ok", files=files, findings=found + stripped, note=NO_RELOCK)


def test_plans(ctx: Ctx) -> list[SandboxPlan]:
    """One plan per folder with requirements*.txt: pip install --user, configured index, pytest if listed."""
    root = ctx.snapshot
    move_pip_config(root)
    folders: dict[str, list[str]] = {}
    for rel in _walk(root):
        p = PurePosixPath(rel)
        if fnmatch(p.name, "requirements*.txt"):
            folders.setdefault("" if str(p.parent) == "." else p.parent.as_posix(), []).append(p.name)
    index = str(ctx.config["registries"]["pypi"]).rstrip("/") + "/simple"
    # [sandbox] scripts off: wheels only, so no setup.py runs during install.
    binary = ("--prefer-binary",) if ctx.config["sandbox"]["scripts"] else ("--only-binary", ":all:")
    plans = []
    for wd, names in sorted(folders.items()):
        seen: set[str] = set()
        listed = {
            e.name
            for n in names
            for e in inventory.requirements(root, (PurePosixPath(wd) / n).as_posix(), seen)
        }
        pytest = "pytest" in listed
        plans.append(
            SandboxPlan(
                image=IMAGE,
                workdir=wd,
                env=ENV,
                install=(
                    "python",
                    "-m",
                    "pip",
                    "install",
                    "--user",
                    "--isolated",
                    "--no-input",
                    "--disable-pip-version-check",
                    "--no-cache-dir",
                    "--index-url",
                    index,
                    *binary,
                    *(a for n in sorted(names) for a in ("-r", n)),
                ),  # fmt: skip
                build=None,
                test=("python", "-m", "pytest", "-q", "-p", "no:cacheprovider") if pytest else None,
                no_test=None if pytest else NO_PYTEST,
            )
        )
    return plans
