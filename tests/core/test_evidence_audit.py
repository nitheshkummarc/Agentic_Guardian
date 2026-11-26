"""Tests for core/evidence.py (E-ids) and core/audit.py (hash-chained audit log)."""

import json
from pathlib import Path

import pytest

from guardian.core import audit, evidence


def test_evidence_ids_are_sequential_and_stored(tmp_path: Path) -> None:
    """Each record gets the next E-id and is appended to evidence.jsonl."""
    store = evidence.Store(tmp_path / "evidence.jsonl")
    assert store.add("tool_output", "raw/syft.json", {"tool": "syft"}) == "E0001"
    assert store.add("file", "package-lock.json", {"line": 3}) == "E0002"
    assert store.get("E0002")["ref"] == "package-lock.json"
    reopened = evidence.Store(tmp_path / "evidence.jsonl")
    assert reopened.add("file", "x", {}) == "E0003"


def test_evidence_unknown_id_raises(tmp_path: Path) -> None:
    """Asking for an id that does not exist is an error, never None."""
    with pytest.raises(KeyError):
        evidence.Store(tmp_path / "evidence.jsonl").get("E0009")


def test_audit_chain_verifies(tmp_path: Path) -> None:
    """A log written by append() verifies."""
    log = tmp_path / "audit.jsonl"
    for i in range(3):
        audit.append(log, {"event": "step", "n": i})
    assert audit.verify(log) is None


def test_audit_detects_an_edited_event(tmp_path: Path) -> None:
    """Changing any recorded event breaks the chain at that line (D35)."""
    log = tmp_path / "audit.jsonl"
    for i in range(3):
        audit.append(log, {"event": "step", "n": i})
    lines = log.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["event"]["n"] = 99
    lines[1] = json.dumps(rec)
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert audit.verify(log) == 2


def test_audit_detects_a_deleted_event(tmp_path: Path) -> None:
    """Removing a line breaks the chain at the next line."""
    log = tmp_path / "audit.jsonl"
    for i in range(3):
        audit.append(log, {"event": "step", "n": i})
    lines = log.read_text(encoding="utf-8").splitlines()
    log.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    assert audit.verify(log) == 2
