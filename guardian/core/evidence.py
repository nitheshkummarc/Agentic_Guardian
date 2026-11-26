"""Evidence store: append-only evidence.jsonl, one record per fact, ids E0001, E0002, ..."""

import json
from pathlib import Path
from typing import Any


class Store:
    """Append-only evidence records of one run."""

    def __init__(self, path: Path) -> None:
        """Open path, counting the records already in it."""
        self.path = path
        self._records: dict[str, dict[str, Any]] = {}
        if path.exists():
            for line in path.read_text(encoding="utf-8").splitlines():
                rec = json.loads(line)
                self._records[rec["id"]] = rec

    def add(self, kind: str, ref: str, data: dict[str, Any]) -> str:
        """Append one record and return its new E-id."""
        eid = f"E{len(self._records) + 1:04d}"
        rec = {"id": eid, "kind": kind, "ref": ref, "data": data}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        self._records[eid] = rec
        return eid

    def get(self, eid: str) -> dict[str, Any]:
        """Return the record with eid; KeyError if it does not exist."""
        return self._records[eid]
