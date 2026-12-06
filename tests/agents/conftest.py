"""Scripted fake model and a small run for agent tests; no live model and no network (agents.md)."""

import json
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from guardian.agents.harness import Env, Task
from guardian.core import config, evidence, workspace
from guardian.core.context import Ctx
from guardian.core.llm import Message, Reply, ToolCall, ToolSpec
from guardian.core.plugins import Registry

CFG = config.load()
PURL = "pkg:npm/lodash@4.17.4"
APP = "const _ = require('lodash');\napp.post('/merge', (req, res) => {\n  _.merge(config, req.body);\n});\n"


@dataclass
class Request:
    """One request the scripted model received."""

    messages: list[Message]
    tools: list[ToolSpec]
    temperature: float
    max_tokens: int


@dataclass
class Scripted:
    """Fake model: answer(messages, n) gives the n-th reply (1-based); every request is kept."""

    answer: Callable[[list[Message], int], Reply]
    provider: str = "scripted"
    model: str = "scripted-1"
    requests: list[Request] = field(default_factory=list)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec],
        *,
        max_tokens: int,
        temperature: float,
        timeout_s: float,
    ) -> Reply:
        """Record the request and return the scripted reply."""
        self.requests.append(Request(list(messages), list(tools), temperature, max_tokens))
        return self.answer(list(messages), len(self.requests))


def final(doc: dict[str, Any]) -> Reply:
    """A final JSON answer."""
    return Reply(text=json.dumps(doc), tokens_in=100, tokens_out=50)


def call(name: str, **args: Any) -> Reply:
    """One tool request."""
    return Reply(text=None, tool_calls=(ToolCall(f"c-{name}", name, args),), tokens_in=100, tokens_out=10)


def script(*replies: Reply) -> Scripted:
    """A model that gives these replies in order, then repeats the last."""
    return Scripted(lambda _m, n: replies[min(n, len(replies)) - 1])


def last_evidence(messages: list[Message]) -> str:
    """Return the evidence id the last tool result started with."""
    tool = next(m for m in reversed(messages) if m.role == "tool")
    return tool.content.split("]", 1)[0].removeprefix("[evidence ")


@dataclass
class Bench:
    """A run with a snapshot, one vulnerability evidence record and a Task on it."""

    root: Path
    ctx: Ctx
    vuln_evidence: str
    foreign_evidence: str

    def env(self, model: Any, registry: Registry | None = None, **agents: Any) -> Env:
        """Return an Env on this run with optional [agents] overrides."""
        limits = {**CFG["agents"], **agents}
        return Env(
            self.ctx, registry or Registry(), model, limits, time.monotonic() + float(limits["budget_s"])
        )

    def task(self, **inputs: Any) -> Task:
        """Return the triage task for V0001 with the vulnerability evidence."""
        doc = {"finding": "V0001", "package": PURL, "summary": "Prototype pollution in merge", **inputs}
        return Task("V0001", PURL, doc, frozenset({self.vuln_evidence}))

    def write(self, rel: str, text: str) -> None:
        """Write a snapshot file."""
        path = self.ctx.snapshot / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


@pytest.fixture
def bench(tmp_path: Path) -> Bench:
    """A fresh run with app.js in the snapshot and evidence E0001 (the finding's) and E0002 (another's)."""
    return make_bench(tmp_path)


def make_bench(tmp_path: Path) -> Bench:
    """Build the bench run under tmp_path."""
    run = workspace.new_run(tmp_path / "runs")
    src = run.root / "src"
    src.mkdir()
    store = evidence.Store(run.root / "evidence.jsonl")
    mine = store.add("vuln_match", "raw/grype.json", {"text": "lodash 4.17.4 merge prototype pollution"})
    other = store.add("vuln_match", "raw/grype.json", {"text": "minimist 1.2.0 prototype pollution"})
    b = Bench(tmp_path, Ctx(run, CFG, store, src, tmp_path / "fetch"), mine, other)
    b.write("app.js", APP)
    return b


def task_doc(user: str) -> dict[str, Any]:
    """Unwrap the JSON document between the boundary lines of a user message."""
    doc: dict[str, Any] = json.loads(user.split("\n", 1)[1].rsplit("\n", 1)[0])
    return doc


def cite_first(messages: list[Message], _n: int) -> Reply:
    """Answer 'yes' citing the first evidence id the task lists (Triage); 'agree' for the Challenger."""
    eid = next(iter(task_doc(messages[1].content)["evidence"]))
    claims = [{"text": "scripted", "evidence": [eid]}]
    if "You are the Challenger" in messages[0].content:
        return final({"verdict": "agree", "claims": claims})
    return final({"affected": "yes", "claims": claims})
