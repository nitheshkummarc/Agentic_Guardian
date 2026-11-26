"""Ctx: what every plugin hook receives (run folder, config, evidence store, the snapshot path)."""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardian.core.evidence import Store
from guardian.core.workspace import Run


@dataclass(frozen=True)
class Ctx:
    """Read-mostly context for one run; plugins write only through run and evidence."""

    run: Run
    config: dict[str, Any]
    evidence: Store
    snapshot: Path
