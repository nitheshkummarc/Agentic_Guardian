"""AgentSpec per agent: eligibility, tools, output schema, prompt, safety rule; limits from [agents]."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardian.agents.schemas import Challenge, Inspect, Output, Triage, Upgrade
from guardian.core.models import Plan, Priority

PROMPTS = Path(__file__).parent / "prompts"
GENERIC_TOOLS = frozenset({"read_file", "search_repo", "get_path", "get_evidence"})


@dataclass(frozen=True)
class AgentSpec:
    """What one agent may see, call and return; the harness enforces every field."""

    name: str
    prompt_file: str
    schema: type[Output]
    tools: frozenset[str]
    # The plugin's agent_tools() join the allow-list (DESIGN.md section 7, "The four agents").
    plugin_tools: bool
    # A Priority for finding agents, a Plan for the Upgrade Reviewer (R1).
    eligible: Callable[[Priority | Plan], bool]
    # Field values when no claim survives the check (R7).
    unclear: Mapping[str, str]
    # True when the output argues for safety; then a package's own text cannot support it (R7).
    safety: Callable[[Output, Mapping[str, Any]], bool]

    def prompt(self, boundary: str) -> str:
        """Return the system prompt with this call's data boundary filled in (R5)."""
        return (PROMPTS / self.prompt_file).read_text(encoding="utf-8").replace("{boundary}", boundary)


def _vuln(p: Priority | Plan) -> bool:
    """Only dependency vulnerabilities go to triage; never secret or signal findings (R1)."""
    return isinstance(p, Priority) and p.kind == "vuln"


def _signal(p: Priority | Plan) -> bool:
    """Signal findings; the orchestrator keeps only package signals, never CI or container ones (R1)."""
    return isinstance(p, Priority) and p.kind == "signal"


def _vuln_or_signal(p: Priority | Plan) -> bool:
    """The Challenger reviews triages and inspections."""
    return _vuln(p) or _signal(p)


def _actionable(p: Priority | Plan) -> bool:
    """Actionable plans with a target version; manual and secret plans get no review."""
    return isinstance(p, Plan) and p.kind == "actionable" and p.to_version is not None


def _triage_safety(out: Output, _: Mapping[str, Any]) -> bool:
    """A 'not affected' triage argues for safety."""
    return isinstance(out, Triage) and out.affected == "no"


def _inspect_safety(out: Output, _: Mapping[str, Any]) -> bool:
    """A 'benign' inspection argues for safety."""
    return isinstance(out, Inspect) and out.verdict == "benign"


def _review_safety(out: Output, _: Mapping[str, Any]) -> bool:
    """A 'low' breaking risk argues the upgrade is safe."""
    return isinstance(out, Upgrade) and out.breaking_risk == "low"


def _challenge_safety(out: Output, inputs: Mapping[str, Any]) -> bool:
    """Agreeing with 'no' or 'benign', or disputing 'yes' or 'suspicious', argues for safety."""
    triage, inspection = inputs.get("triage") or {}, inputs.get("inspection") or {}
    safe_first = triage.get("affected") == "no" or inspection.get("verdict") == "benign"
    unsafe_first = triage.get("affected") == "yes" or inspection.get("verdict") == "suspicious"
    return isinstance(out, Challenge) and (
        (out.verdict == "agree" and safe_first) or (out.verdict == "disagree" and unsafe_first)
    )


TRIAGE = AgentSpec(
    "triage_analyst",
    "triage_analyst.md",
    Triage,
    GENERIC_TOOLS,
    True,
    _vuln,
    {"affected": "unclear"},
    _triage_safety,
)
CHALLENGER = AgentSpec(
    "challenger",
    "challenger.md",
    Challenge,
    GENERIC_TOOLS,
    True,
    _vuln_or_signal,
    {"verdict": "unclear"},
    _challenge_safety,
)
# Archive tools come from the owning plugin; get_evidence reads the task's own records.
INSPECTOR = AgentSpec(
    "package_inspector",
    "package_inspector.md",
    Inspect,
    frozenset({"get_evidence"}),
    True,
    _signal,
    {"verdict": "unclear"},
    _inspect_safety,
)
REVIEWER = AgentSpec(
    "upgrade_reviewer",
    "upgrade_reviewer.md",
    Upgrade,
    frozenset({"read_file", "search_repo", "get_evidence"}),
    True,
    _actionable,
    {"breaking_risk": "unclear"},
    _review_safety,
)
