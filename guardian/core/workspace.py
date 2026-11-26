"""Workspace paths: the project root and the .cache/ folders every module writes under (D54)."""

import os
import shutil
import stat
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]


def cache_dir(*parts: str) -> Path:
    """Return ROOT/.cache/<parts>, creating it if missing."""
    path = ROOT.joinpath(".cache", *parts)
    path.mkdir(parents=True, exist_ok=True)
    return path


def remove_tree(path: Path) -> None:
    """Delete path and everything under it, including read-only files such as git objects; missing is fine."""

    def make_writable(func: Callable[..., Any], target: str, _: object) -> None:
        """Clear the read-only bit that stops Windows from deleting the file, then retry."""
        os.chmod(target, stat.S_IWRITE)
        func(target)

    if path.exists():
        shutil.rmtree(path, onerror=make_writable)
