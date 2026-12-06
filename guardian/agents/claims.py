"""Claim checker (R7): cited ids must exist and belong to the finding; quotes must match stored evidence."""

import json
import re
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Any

from guardian.agents.schemas import Claim
from guardian.core.evidence import Store

LINE_NO = re.compile(r"^\d+: ", re.M)


@dataclass
class Checked:
    """Claims that passed, and why each dropped one failed."""

    kept: list[Claim] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)


def evidence_text(rec: dict[str, Any]) -> str:
    """Return the text a quote is matched against: data.text (line numbers removed), else the data as JSON."""
    data = rec.get("data") or {}
    text = data.get("text")
    if not isinstance(text, str):
        return json.dumps(data, sort_keys=True)
    return LINE_NO.sub("", text) if data.get("numbered") else text


def _norm(s: str) -> str:
    """Collapse whitespace: a quote may wrap differently from the stored text."""
    return " ".join(s.split())


def check(claims: list[Claim], allowed: Collection[str], store: Store, *, safety: bool) -> Checked:
    """Keep claims whose ids are allowed and stored and whose quote matches; safety needs other evidence."""
    out = Checked()
    for c in claims:
        recs = []
        for eid in c.evidence:
            try:
                recs.append(store.get(eid) if eid in allowed else None)
            except KeyError:
                recs.append(None)
        if any(r is None for r in recs):
            out.dropped.append(f"{c.evidence}: unknown or not this finding's evidence")
        elif c.quote and not any(_norm(c.quote) in _norm(evidence_text(r)) for r in recs if r):
            out.dropped.append(f"{c.evidence}: quote not found in the cited evidence")
        elif safety and all((r or {}).get("data", {}).get("self_description") for r in recs):
            out.dropped.append(f"{c.evidence}: a package's own text is not evidence of safety")
        else:
            out.kept.append(c)
    return out
