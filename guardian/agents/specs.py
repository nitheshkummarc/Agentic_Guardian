"""AgentSpec per agent: eligibility, tools, output schema, prompt, safety rule; limits from [agents]."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardian.agents.schemas import Challenge, Output, Triage
from guardian.core.models import Priority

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
    eligible: Callable[[Priority], bool]
    # Field values when no claim survives the check (R7).
    unclear: Mapping[str, str]
    # True when the output argues for safety; then a package's own text cannot support it (R7).
    safety: Callable[[Output, Mapping[str, Any]], bool]

    def prompt(self, boundary: str) -> str:
        """Return the system prompt with this call's data boundary filled in (R5)."""
        return (PROMPTS / self.prompt_file).read_text(encoding="utf-8").replace("{boundary}", boundary)


def _vuln(p: Priority) -> bool:
    """Only dependency vulnerabilities go to agents; never secret or signal findings (R1)."""
    return p.kind == "vuln"


def _triage_safety(out: Output, _: Mapping[str, Any]) -> bool:
    """A 'not affected' triage argues for safety."""
    return isinstance(out, Triage) and out.affected == "no"


def _challenge_safety(out: Output, inputs: Mapping[str, Any]) -> bool:
    """Agreeing with 'not affected' or disputing 'affected' argues for safety."""
    first = (inputs.get("triage") or {}).get("affected")
    return isinstance(out, Challenge) and (
        (out.verdict == "agree" and first == "no") or (out.verdict == "disagree" and first == "yes")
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
    _vuln,
    {"verdict": "unclear"},
    _challenge_safety,
)
