"""Agent call records under raw/agents/, the replay cache (R12) and one audit event per call (R13)."""

import hashlib
import json
import re
import threading
from collections.abc import Sequence
from dataclasses import asdict
from pathlib import Path
from typing import Any

from guardian.core import audit, workspace
from guardian.core.llm import LlmError, Message, Model, Reply, ToolCall, ToolSpec
from guardian.core.workspace import Run

REPLAY = workspace.ROOT / ".cache" / "replay"
# Parallel agents share one evidence store, raw/ folder and audit chain.
LOCK = threading.Lock()
# The per-call boundary is random (R5); a replay must match the same request under any boundary.
BOUNDARY = re.compile(r"DATA-[0-9a-f]{16}")


def request_hash(provider: str, model: str, messages: Sequence[Message], **extra: Any) -> str:
    """SHA-256 over provider, model, messages (boundary blanked), settings: replay key, prompt hash."""
    body = {"provider": provider, "model": model, "messages": [asdict(m) for m in messages], **extra}
    text = BOUNDARY.sub("DATA-boundary", json.dumps(body, sort_keys=True, default=str))
    return hashlib.sha256(text.encode()).hexdigest()


def record(run: Run, finding: str, name: str, doc: dict[str, Any]) -> str:
    """Write raw/agents/<finding>/<name>.json once (then <name>-2, ...); return its path in raw/."""
    data = json.dumps(doc, indent=1, sort_keys=True, default=str).encode()
    with LOCK:
        n = 1
        while True:
            rel = f"agents/{finding}/{name}{f'-{n}' if n > 1 else ''}.json"
            try:
                run.write_raw(rel, data)
                return rel
            except FileExistsError:
                n += 1


def audit_event(run: Run, event: dict[str, Any]) -> None:
    """Append one event to audit.jsonl; an agent_call also goes to events.jsonl when the run keeps one."""
    with LOCK:
        audit.append(run.root / "audit.jsonl", event)
        if event.get("event") == "agent_call" and (run.root / workspace.EVENTS).is_file():
            workspace.append_event(run, event)


class Replay:
    """Model wrapper: a request seen before returns the stored answer; otherwise ask inner and store it."""

    def __init__(self, inner: Model | None, provider: str, model: str, root: Path = REPLAY) -> None:
        """Wrap inner (None: replay only) for the pinned provider and model."""
        self.inner = inner
        self.provider = provider
        self.model = model
        self.root = root

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec],
        *,
        max_tokens: int,
        temperature: float,
        timeout_s: float,
    ) -> Reply:
        """Return the recorded answer for this exact request, else the inner model's (then recorded)."""
        key = request_hash(
            self.provider,
            self.model,
            messages,
            tools=[asdict(t) for t in tools],
            max_tokens=max_tokens,
            temperature=temperature,
        )
        path = self.root / f"{key}.json"
        if path.is_file():
            doc = json.loads(path.read_text(encoding="utf-8"))
            calls = tuple(ToolCall(**c) for c in doc.pop("tool_calls"))
            return Reply(tool_calls=calls, **doc)
        if self.inner is None:
            raise LlmError("no recorded answer for this request (replay only)")
        reply = self.inner.chat(
            messages, tools, max_tokens=max_tokens, temperature=temperature, timeout_s=timeout_s
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        workspace.write_atomic(path, json.dumps(asdict(reply), sort_keys=True).encode())
        return reply
