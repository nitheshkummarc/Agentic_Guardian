"""Tests for core/workspace.py: paths inside the workspace and tree removal."""

import os
import stat
from pathlib import Path

import pytest

from guardian.core import workspace


def test_cache_dir_is_inside_the_workspace() -> None:
    """cache_dir() creates and returns a folder under ROOT/.cache (D54)."""
    path = workspace.cache_dir("probe-test")
    assert path.is_dir()
    assert path.resolve().is_relative_to(workspace.ROOT.resolve())


def test_remove_tree_deletes_read_only_files(tmp_path: Path) -> None:
    """remove_tree() deletes a tree holding read-only files, as git leaves its object files (B-005)."""
    tree = tmp_path / "repo" / ".git" / "objects" / "ab"
    tree.mkdir(parents=True)
    obj = tree / "cdef"
    obj.write_bytes(b"x")
    os.chmod(obj, stat.S_IREAD)
    workspace.remove_tree(tmp_path / "repo")
    assert not (tmp_path / "repo").exists()


def test_remove_tree_ignores_a_missing_path(tmp_path: Path) -> None:
    """remove_tree() on a path that does not exist does nothing."""
    workspace.remove_tree(tmp_path / "missing")


def test_each_pytest_session_gets_its_own_temp_folder(tmp_path_factory: pytest.TempPathFactory) -> None:
    """pytest temp is a numbered per-session folder under .cache/pytest: no session wipes another (B-052)."""
    base = tmp_path_factory.getbasetemp().resolve()
    assert base.is_relative_to((workspace.ROOT / ".cache" / "pytest").resolve())
    assert base.name.startswith("pytest-") and base.name.removeprefix("pytest-").isdigit()
