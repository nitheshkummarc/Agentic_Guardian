"""Agent output schemas (R6): no extra fields, enums, length caps; validated by code, never trusted."""

import json
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

EvidenceId = Annotated[str, StringConstraints(pattern=r"^E\d{4,6}$")]
Short = Annotated[str, StringConstraints(min_length=1, max_length=200)]
FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*)\n\s*```\s*$", re.S)


class Output(BaseModel):
    """Base for agent outputs: unknown fields are refused."""

    model_config = ConfigDict(extra="forbid")


class Claim(Output):
    """One statement with the evidence ids it rests on and an optional exact quote from that evidence."""

    text: Annotated[str, StringConstraints(min_length=1, max_length=300)]
    evidence: Annotated[list[EvidenceId], Field(min_length=1, max_length=5)]
    quote: Annotated[str, StringConstraints(min_length=1, max_length=200)] | None = None


class Triage(Output):
    """Triage Analyst: is this repo affected, under which conditions, with what impact."""

    affected: Literal["yes", "no", "unclear"]
    conditions: Annotated[list[Short], Field(max_length=5)] = []
    impact: Annotated[str, StringConstraints(max_length=400)] = ""
    claims: Annotated[list[Claim], Field(max_length=8)] = []


class Challenge(Output):
    """Challenger: agree or disagree with a triage, the counter-evidence, and checks still missing."""

    verdict: Literal["agree", "disagree", "unclear"]
    claims: Annotated[list[Claim], Field(max_length=8)] = []
    missing_checks: Annotated[list[Short], Field(max_length=5)] = []


class Inspect(Output):
    """Package Inspector: what the flagged package does, indicators with quotes, benign reasons, unknowns."""

    verdict: Literal["suspicious", "benign", "unclear"]
    behaviour: Annotated[str, StringConstraints(max_length=400)] = ""
    # Indicators: each a claim citing the file read and quoting the line.
    claims: Annotated[list[Claim], Field(max_length=8)] = []
    benign: Annotated[list[Short], Field(max_length=5)] = []
    unknowns: Annotated[list[Short], Field(max_length=5)] = []


class Upgrade(Output):
    """Upgrade Reviewer: how likely the plan breaks this app, the usages affected, checks to run."""

    breaking_risk: Literal["low", "medium", "high", "unclear"]
    usages: Annotated[list[Short], Field(max_length=8)] = []
    claims: Annotated[list[Claim], Field(max_length=8)] = []
    checks: Annotated[list[Short], Field(max_length=5)] = []


def parse(schema: type[Output], text: str | None) -> tuple[Output | None, str | None]:
    """Return (validated output, None) or (None, short reason); a ```json fence is allowed."""
    if not text or not text.strip():
        return None, "empty answer"
    body = m.group(1) if (m := FENCE.match(text)) else text
    try:
        doc: Any = json.loads(body)
    except ValueError:
        return None, "not a JSON object"
    if not isinstance(doc, dict):
        return None, "not a JSON object"
    try:
        return schema.model_validate(doc), None
    except ValidationError as e:
        # Field paths and error types only: the values are the model's own text.
        return None, "; ".join(
            f"{'.'.join(map(str, x['loc'])) or '(root)'}: {x['type']}" for x in e.errors()[:8]
        )
