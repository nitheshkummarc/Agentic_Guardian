"""Model client: one chat interface, Groq, Gemini and DeepSeek adapters; keys from env or .env (D51)."""

import json
import os
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal, Protocol

import httpx

from guardian.core import http, workspace

Role = Literal["system", "user", "assistant", "tool"]
ENV_FILE = workspace.ROOT / ".env"
# Rate limits (HTTP 429): wait as the server asks, at most this many times and this long in total.
RATE_LIMIT_RETRIES = 3
RATE_LIMIT_WAIT_S = 90.0
# Groq answers 400 with these codes when it cannot parse the model's own output; one more try.
OUTPUT_RETRY_CODES = frozenset({"tool_use_failed", "output_parse_failed"})
TOOL_USE_RETRIES = 1


class LlmError(Exception):
    """A model request failed, was refused by the HTTP policy, or came back malformed."""


class NoKey(LlmError):
    """The provider's API key is not set: agents are not_run (R11)."""


class OutputRejected(LlmError):
    """The provider refused the model's own output (an OUTPUT_RETRY_CODES 400) after the retries."""


@dataclass(frozen=True)
class ToolCall:
    """One tool request from the model; args is {} plus "_raw" when the model sent invalid JSON."""

    id: str
    name: str
    args: dict[str, Any]


@dataclass(frozen=True)
class Message:
    """One chat message in provider-neutral form."""

    role: Role
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    tool_call_id: str | None = None
    name: str | None = None


@dataclass(frozen=True)
class ToolSpec:
    """A tool offered to the model: name, one-line description, JSON schema of its arguments."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass(frozen=True)
class Reply:
    """One model answer: final text or tool calls; truncated when the output cap cut it."""

    text: str | None
    tool_calls: tuple[ToolCall, ...] = ()
    tokens_in: int | None = None
    tokens_out: int | None = None
    truncated: bool = False
    # "provider model" that produced this answer (the fallback's when it answered).
    answered_by: str | None = None


class Model(Protocol):
    """What the harness calls: the real Client, the replay wrapper or a scripted test model."""

    provider: str
    model: str

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec],
        *,
        max_tokens: int,
        temperature: float,
        timeout_s: float,
    ) -> Reply:
        """Send one request and return the answer."""
        ...


@dataclass(frozen=True)
class Provider:
    """Endpoint, key variable and wire format of one provider."""

    url: str
    key_var: str
    wire: Literal["openai", "gemini"]


PROVIDERS: dict[str, Provider] = {
    "groq": Provider("https://api.groq.com/openai/v1/chat/completions", "GROQ_API_KEY", "openai"),
    "deepseek": Provider("https://api.deepseek.com/chat/completions", "DEEPSEEK_API_KEY", "openai"),
    "gemini": Provider(
        "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        "GEMINI_API_KEY",
        "gemini",
    ),
}


def read_key(var: str, env_file: Path | None = None) -> str | None:
    """Return var from the process environment, else from KEY=VALUE lines in .env, else None."""
    if value := os.environ.get(var, "").strip():
        return value
    env_file = env_file or ENV_FILE
    if not env_file.is_file():
        return None
    for line in env_file.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.strip().partition("=")
        if sep and name.strip() == var and (value := value.strip().strip("'\"")):
            return value
    return None


@dataclass
class Client:
    """Real model client for one pinned provider and model; every request goes through core/http.py."""

    provider: str
    model: str
    key: str = field(repr=False)
    http_cfg: Mapping[str, Any] = field(repr=False)
    transport: httpx.BaseTransport | None = field(default=None, repr=False)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec],
        *,
        max_tokens: int,
        temperature: float,
        timeout_s: float,
    ) -> Reply:
        """Send one request in the provider's wire format and parse the answer."""
        p = PROVIDERS[self.provider]
        if p.wire == "openai":
            body = openai_body(self.model, messages, tools, max_tokens, temperature)
            headers = {"Authorization": f"Bearer {self.key}"}
        else:
            body = gemini_body(messages, tools, max_tokens, temperature)
            headers = {"x-goog-api-key": self.key}
        waited, tool_retries = 0.0, 0
        for attempt in range(RATE_LIMIT_RETRIES + TOOL_USE_RETRIES + 1):
            try:
                doc = http.post_json(
                    p.url.format(model=self.model),
                    body,
                    headers=headers,
                    allowed_hosts=self.http_cfg["allowed_hosts"],
                    max_bytes=self.http_cfg["max_bytes"],
                    timeout_s=timeout_s,
                    transport=self.transport,
                )
                break
            except http.HttpError as e:
                if e.status == 400 and e.code in OUTPUT_RETRY_CODES:
                    if tool_retries < TOOL_USE_RETRIES:
                        tool_retries += 1
                        continue
                    raise OutputRejected(str(e)) from e
                limited = attempt - tool_retries
                wait = e.retry_after if e.retry_after is not None else 2.0 ** (limited + 2)
                if e.status != 429 or limited == RATE_LIMIT_RETRIES or waited + wait > RATE_LIMIT_WAIT_S:
                    raise LlmError(str(e)) from e
                waited += wait
                time.sleep(wait)
        try:
            reply = openai_reply(doc) if p.wire == "openai" else gemini_reply(doc)
            return replace(reply, answered_by=f"{self.provider} {self.model}")
        except (KeyError, IndexError, TypeError, ValueError) as e:
            raise LlmError(f"malformed answer from {self.provider}: {type(e).__name__}") from e


def client(cfg: Mapping[str, Any], transport: httpx.BaseTransport | None = None, role: str = "") -> Client:
    """Build the [agents] <role>_provider, <role>_model client (default: provider, model); NoKey: no key."""
    agents = cfg["agents"]
    name = str(agents.get(f"{role}_provider") or agents["provider"]) if role else str(agents["provider"])
    model = str(agents.get(f"{role}_model") or "") if role else str(agents["model"])
    if role and not model:
        if role == "fallback":
            raise LlmError("no fallback_model set")
        model = str(agents["model"])
    if name not in PROVIDERS:
        raise LlmError(f"unknown provider {name!r}; one of {', '.join(PROVIDERS)}")
    key = read_key(PROVIDERS[name].key_var)
    if key is None:
        raise NoKey(f"{PROVIDERS[name].key_var} is not set")
    return Client(name, model, key, cfg["http"], transport)


class Fallback:
    """Sends each request to the agent's own model and, if that fails, to the fallback (owner, 2026-12-07)."""

    def __init__(self, primary: Model, fallback: Model) -> None:
        """Wrap primary; its provider and model stay the ones recorded as configured."""
        self.primary = primary
        self.fallback = fallback
        self.provider = primary.provider
        self.model = primary.model

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[ToolSpec],
        *,
        max_tokens: int,
        temperature: float,
        timeout_s: float,
    ) -> Reply:
        """Return the primary's answer, or the fallback's when the primary raised LlmError."""
        try:
            return self.primary.chat(
                messages, tools, max_tokens=max_tokens, temperature=temperature, timeout_s=timeout_s
            )
        except LlmError:
            return self.fallback.chat(
                messages, tools, max_tokens=max_tokens, temperature=temperature, timeout_s=timeout_s
            )


def _args(raw: Any) -> dict[str, Any]:
    """Decode tool arguments; anything but a JSON object becomes {"_raw": text} for the guards to refuse."""
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {"_raw": str(raw)}
    return value if isinstance(value, dict) else {"_raw": str(raw)}


def openai_body(
    model: str, messages: Sequence[Message], tools: Sequence[ToolSpec], max_tokens: int, temperature: float
) -> dict[str, Any]:
    """Chat-completions request body (Groq, DeepSeek)."""
    out: list[dict[str, Any]] = []
    for m in messages:
        msg: dict[str, Any] = {"role": m.role, "content": m.content}
        if m.tool_calls:
            msg["tool_calls"] = [
                {
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": json.dumps(c.args)},
                }
                for c in m.tool_calls
            ]
        if m.tool_call_id:
            msg["tool_call_id"] = m.tool_call_id
        out.append(msg)
    body: dict[str, Any] = {
        "model": model,
        "messages": out,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if tools:
        body["tools"] = [
            {
                "type": "function",
                "function": {"name": t.name, "description": t.description, "parameters": t.parameters},
            }
            for t in tools
        ]
    return body


def openai_reply(doc: Any) -> Reply:
    """Parse a chat-completions answer."""
    choice = doc["choices"][0]
    msg = choice["message"]
    calls = tuple(
        ToolCall(
            str(c.get("id") or f"call{i}"), str(c["function"]["name"]), _args(c["function"].get("arguments"))
        )
        for i, c in enumerate(msg.get("tool_calls") or [])
    )
    usage = doc.get("usage") or {}
    return Reply(
        text=msg.get("content") if not calls else None,
        tool_calls=calls,
        tokens_in=usage.get("prompt_tokens"),
        tokens_out=usage.get("completion_tokens"),
        truncated=choice.get("finish_reason") == "length",
    )


def gemini_body(
    messages: Sequence[Message], tools: Sequence[ToolSpec], max_tokens: int, temperature: float
) -> dict[str, Any]:
    """generateContent request body; the system message becomes systemInstruction."""
    contents: list[dict[str, Any]] = []
    system = [m.content for m in messages if m.role == "system"]
    for m in messages:
        if m.role == "user":
            contents.append({"role": "user", "parts": [{"text": m.content}]})
        elif m.role == "assistant":
            parts: list[dict[str, Any]] = [{"text": m.content}] if m.content else []
            parts += [{"functionCall": {"name": c.name, "args": c.args}} for c in m.tool_calls]
            contents.append({"role": "model", "parts": parts})
        elif m.role == "tool":
            response = {"name": m.name or "", "response": {"content": m.content}}
            contents.append({"role": "user", "parts": [{"functionResponse": response}]})
    body: dict[str, Any] = {
        "contents": contents,
        "generationConfig": {"temperature": temperature, "maxOutputTokens": max_tokens},
    }
    if system:
        body["systemInstruction"] = {"parts": [{"text": "\n\n".join(system)}]}
    if tools:
        decls = [{"name": t.name, "description": t.description, "parameters": t.parameters} for t in tools]
        body["tools"] = [{"functionDeclarations": decls}]
    return body


def gemini_reply(doc: Any) -> Reply:
    """Parse a generateContent answer; Gemini gives calls no id, so they are numbered."""
    cand = doc["candidates"][0]
    parts = (cand.get("content") or {}).get("parts") or []
    calls = tuple(
        ToolCall(f"call{i}", str(p["functionCall"]["name"]), _args(p["functionCall"].get("args")))
        for i, p in enumerate(q for q in parts if "functionCall" in q)
    )
    text = "".join(str(p["text"]) for p in parts if "text" in p)
    usage = doc.get("usageMetadata") or {}
    return Reply(
        text=text if not calls else None,
        tool_calls=calls,
        tokens_in=usage.get("promptTokenCount"),
        tokens_out=usage.get("candidatesTokenCount"),
        truncated=cand.get("finishReason") == "MAX_TOKENS",
    )
