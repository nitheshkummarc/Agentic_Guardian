"""Hash-chained audit.jsonl (D35): each record holds the hash of the one before it."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _digest(prev: str, at: str, event: dict[str, Any]) -> str:
    """Return the SHA-256 that binds a record to its predecessor."""
    body = json.dumps({"prev": prev, "at": at, "event": event}, sort_keys=True)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def append(path: Path, event: dict[str, Any]) -> str:
    """Append event to the chain and return its hash."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    prev = json.loads(lines[-1])["hash"] if lines else GENESIS
    at = datetime.now(UTC).isoformat()
    rec = {"prev": prev, "at": at, "event": event, "hash": _digest(prev, at, event)}
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
    return str(rec["hash"])


def verify(path: Path) -> int | None:
    """Return the 1-based line of the first broken record, or None when the chain is intact."""
    prev = GENESIS
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        rec = json.loads(line)
        if rec["prev"] != prev or rec["hash"] != _digest(prev, rec["at"], rec["event"]):
            return n
        prev = rec["hash"]
    return None
