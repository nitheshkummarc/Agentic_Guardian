"""Workspace paths (D54) and the run folder runs/<id>/ with atomic step files and write-once raw output."""

import json
import os
import secrets
import shutil
import stat
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[2]
M = TypeVar("M", bound=BaseModel)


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


def write_atomic(path: Path, data: bytes) -> None:
    """Write path through a temp file and a rename, creating parent folders."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)


RUNS = ROOT / "runs"
# Progress events of a run started through steps/sequence.py (step start and finish, agent calls).
EVENTS = "events.jsonl"


class Run:
    """One run folder runs/<id>/: step results in steps/, raw tool output in raw/ (written once)."""

    def __init__(self, run_id: str, root: Path) -> None:
        """Bind to an existing run folder."""
        self.id = run_id
        self.root = root

    def write_step(self, name: str, result: BaseModel) -> Path:
        """Write steps/<name>.json atomically (temp file, then rename)."""
        return self.write_json(f"steps/{name}.json", result)

    def read_step(self, name: str, model: type[M]) -> M:
        """Read steps/<name>.json through model; a file that does not match raises ValueError."""
        return model.model_validate_json((self.root / "steps" / f"{name}.json").read_text(encoding="utf-8"))

    def write_json(self, name: str, result: BaseModel) -> Path:
        """Write <name> at the run root atomically (run.json, report.json)."""
        path = self.root / name
        write_atomic(path, result.model_dump_json(indent=2).encode())
        return path

    def write_raw(self, name: str, data: bytes) -> Path:
        """Write raw/<name> once; an existing file is never replaced (FileExistsError)."""
        path = self.raw_path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as fh:
            fh.write(data)
        return path

    def raw_path(self, name: str) -> Path:
        """Return raw/<name>, refusing names that leave raw/."""
        raw = (self.root / "raw").resolve()
        path = (raw / name).resolve()
        if not path.is_relative_to(raw) or path == raw:
            raise ValueError(f"raw name leaves raw/: {name}")
        return path


def new_run(runs_dir: Path = RUNS) -> Run:
    """Create runs/<YYYYMMDDTHHMMSSZ-xxxx>/ with steps/ and raw/ and return it."""
    while True:
        run_id = f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(2)}"
        root = runs_dir / run_id
        try:
            root.mkdir(parents=True)
        except FileExistsError:
            continue
        (root / "steps").mkdir()
        (root / "raw").mkdir()
        return Run(run_id, root)


def open_run(runs_dir: Path, run_id: str) -> Run:
    """Return the existing run run_id; FileNotFoundError if absent."""
    root = runs_dir / run_id
    if not (root / "steps").is_dir():
        raise FileNotFoundError(f"no run {run_id} in {runs_dir}")
    return Run(run_id, root)


def append_event(run: Run, event: dict[str, Any]) -> dict[str, Any]:
    """Append event with its time to events.jsonl and return it as written."""
    rec = {"at": datetime.now(UTC).isoformat(), **event}
    with (run.root / EVENTS).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def read_events(root: Path) -> list[dict[str, Any]]:
    """Return every event in root/events.jsonl; [] when the run has none (a run older than the file)."""
    path = root / EVENTS
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
