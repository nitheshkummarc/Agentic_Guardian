"""Harness guards: tool allow-list (R3), path jail (R4), egress scan (R2), fixed budgets (R10)."""

import json
import math
import re
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from guardian.core import redact, scanners
from guardian.core.base import ToolRefused
from guardian.core.llm import Message, Reply

# Characters per tool result handed to the model.
READ_CAP = 20_000
DRIVE = re.compile(r"^[A-Za-z]:")


class Refused(ToolRefused):
    """A tool call refused by the allow-list or the jail; the model is told and the call continues."""


class BudgetHit(Exception):
    """A fixed limit was reached: the agent ends with status budget and its partial output is dropped."""


class Blocked(Exception):
    """The egress scan could not run, or a value it found could not be masked: the call is blocked."""


@dataclass
class Budget:
    """Per-call limits from [agents], plus the stage deadline (time.monotonic) shared by every agent."""

    max_turns: int
    max_tool_calls: int
    max_input_tokens: int
    max_output_tokens: int
    call_timeout_s: float
    deadline: float
    turns: int = 0
    tool_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0

    @classmethod
    def from_config(cls, agents: Mapping[str, Any], deadline: float) -> "Budget":
        """Read the limits from the [agents] table."""
        return cls(
            int(agents["max_turns"]),
            int(agents["max_tool_calls"]),
            int(agents["max_input_tokens"]),
            int(agents["max_output_tokens"]),
            float(agents["call_timeout_s"]),
            deadline,
        )

    def turn(self, messages: Sequence[Message]) -> float:
        """Count one model request and return its timeout; BudgetHit past turns, input or deadline."""
        if self.turns >= self.max_turns:
            raise BudgetHit(f"max_turns {self.max_turns} reached")
        if (est := estimate_tokens(messages)) > self.max_input_tokens:
            raise BudgetHit(f"request of about {est} tokens exceeds max_input_tokens {self.max_input_tokens}")
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise BudgetHit("budget_s for the agent stage used up")
        self.turns += 1
        return min(self.call_timeout_s, left)

    def tool(self) -> None:
        """Count one tool invocation; BudgetHit past max_tool_calls."""
        if self.tool_calls >= self.max_tool_calls:
            raise BudgetHit(f"max_tool_calls {self.max_tool_calls} reached")
        self.tool_calls += 1

    def used(self, reply: Reply) -> None:
        """Add the reply's token counts; an answer cut by the output cap is a budget hit."""
        self.tokens_in += reply.tokens_in or 0
        self.tokens_out += reply.tokens_out or 0
        if reply.truncated:
            raise BudgetHit(f"answer cut at max_output_tokens {self.max_output_tokens}")


def estimate_tokens(messages: Sequence[Message]) -> int:
    """Rough input size: 4 characters per token over contents and tool arguments."""
    chars = sum(len(m.content) + sum(len(json.dumps(c.args)) for c in m.tool_calls) for m in messages)
    return math.ceil(chars / 4)


def allow(name: str, allowed: Collection[str]) -> None:
    """Refuse a tool outside the agent's fixed list (R3)."""
    if name not in allowed:
        raise Refused(f"tool {name!r} is not allowed for this agent")


def jail(rel: Any, root: Path) -> Path:
    """Resolve a relative path inside root; refuse absolute, '..', .git and escaping links (R4)."""
    if not isinstance(rel, str) or not rel.strip() or "\x00" in rel:
        raise Refused("path must be a non-empty relative path")
    posix = PurePosixPath(rel.replace("\\", "/"))
    if posix.is_absolute() or DRIVE.match(rel) or ".." in posix.parts:
        raise Refused(f"path {rel!r} is outside the allowed folder")
    if ".git" in posix.parts:
        raise Refused("the .git folder is not readable")
    base = root.resolve()
    path = (base / posix).resolve()
    if not path.is_relative_to(base):
        raise Refused(f"path {rel!r} leaves the allowed folder through a link")
    if not path.is_file():
        raise Refused(f"no file {rel!r}")
    return path


def cap(text: str, limit: int = READ_CAP) -> str:
    """Cut text at limit characters and say so."""
    return text if len(text) <= limit else text[:limit] + f"\n[cut at {limit} characters]"


def egress(text: str) -> tuple[str, int]:
    """Mask with redact.mask, then with every Gitleaks hit; Blocked if it fails or a hit survives (R2)."""
    text, masked = redact.mask(text)
    hits = _scan(text)
    if not hits:
        return text, masked
    for value in hits:
        text = text.replace(value, redact.MASK)
    if _scan(text):
        raise Blocked("a value the egress scan found could not be masked")
    return text, masked + len(hits)


def _scan(text: str) -> list[str]:
    """Return the values Gitleaks finds in text (memory only); Blocked when it cannot run."""
    res = scanners.gitleaks_stdin(text)
    if res.exit_code != 0:
        raise Blocked(f"egress scan did not run: {res.error or f'exit {res.exit_code}'}")
    try:
        items = json.loads(res.stdout or b"[]")
    except ValueError as e:
        raise Blocked("egress scan output is not JSON") from e
    return sorted({str(i.get("Secret") or "") for i in items} - {""}, key=len, reverse=True)
