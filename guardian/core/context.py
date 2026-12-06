"""Ctx: what every plugin hook receives (run folder, config, evidence store, the snapshot path)."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from guardian.core import workspace
from guardian.core.evidence import Store
from guardian.core.workspace import Run

# Registry metadata and archives cache (D63).
FETCH_ROOT = workspace.ROOT / ".cache" / "fetch"


@dataclass(frozen=True)
class Ctx:
    """Read-mostly context for one run; plugins write only through run and evidence."""

    run: Run
    config: dict[str, Any]
    evidence: Store
    snapshot: Path
    # Tests point it at a temp folder.
    fetch_root: Path = FETCH_ROOT
    # None: real network through core/http.py; tests pass a MockTransport.
    transport: httpx.BaseTransport | None = None
