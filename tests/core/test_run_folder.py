"""Tests for the run folder in core/workspace.py: run ids, atomic step files, write-once raw output."""

import re
from pathlib import Path

import pytest
from pydantic import BaseModel

from guardian.core import workspace


class Demo(BaseModel):
    """A small step result for the tests."""

    n: int


def test_run_id_format(tmp_path: Path) -> None:
    """Run ids look like 20261126T101500Z-ab12 (DESIGN.md section 8) and are unique."""
    a = workspace.new_run(tmp_path)
    b = workspace.new_run(tmp_path)
    assert re.fullmatch(r"\d{8}T\d{6}Z-[0-9a-f]{4}", a.id)
    assert a.id != b.id
    assert (a.root / "raw").is_dir() and (a.root / "steps").is_dir()


def test_step_round_trip(tmp_path: Path) -> None:
    """A step result is written atomically and read back through its model."""
    run = workspace.new_run(tmp_path)
    run.write_step("s1", Demo(n=3))
    assert run.read_step("s1", Demo) == Demo(n=3)
    assert not list((run.root / "steps").glob("*.tmp"))


def test_malformed_step_fails_at_read(tmp_path: Path) -> None:
    """A step file that does not match its model is an error (testing.md)."""
    run = workspace.new_run(tmp_path)
    (run.root / "steps" / "s1.json").write_text('{"n": "x"}', encoding="utf-8")
    with pytest.raises(ValueError):
        run.read_step("s1", Demo)


def test_raw_output_is_write_once(tmp_path: Path) -> None:
    """Raw tool output is written once and never replaced (guardian.md, Honesty)."""
    run = workspace.new_run(tmp_path)
    path = run.write_raw("syft.json", b"{}")
    assert path.read_bytes() == b"{}"
    with pytest.raises(FileExistsError):
        run.write_raw("syft.json", b"{changed}")
    assert path.read_bytes() == b"{}"


@pytest.mark.parametrize("name", ["../x.json", "/abs.json", "a/../../x"])
def test_raw_name_cannot_escape(tmp_path: Path, name: str) -> None:
    """Raw names stay inside raw/."""
    run = workspace.new_run(tmp_path)
    with pytest.raises(ValueError):
        run.write_raw(name, b"x")


def test_open_existing_run(tmp_path: Path) -> None:
    """open_run() finds a run by id; an unknown id is an error."""
    run = workspace.new_run(tmp_path)
    assert workspace.open_run(tmp_path, run.id).root == run.root
    with pytest.raises(FileNotFoundError):
        workspace.open_run(tmp_path, "20990101T000000Z-0000")
