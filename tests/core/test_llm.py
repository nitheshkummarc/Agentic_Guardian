"""Model client: request bodies and answers per provider, key handling, HTTP policy; MockTransport only."""

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from guardian.core import config, llm
from guardian.core.llm import Message, ToolCall, ToolSpec

CFG = config.load()
TOOLS = [
    ToolSpec("read_file", "Read a file.", {"type": "object", "properties": {"path": {"type": "string"}}})
]
CHAT = [
    Message("system", "rules"),
    Message("user", "task"),
    Message("assistant", "", (ToolCall("c1", "read_file", {"path": "app.js"}),)),
    Message("tool", "file text", tool_call_id="c1", name="read_file"),
]
FAKE_KEY = "test-key-not-real"


def answering(doc: dict[str, Any], seen: list[httpx.Request], status: int = 200) -> httpx.MockTransport:
    """Return doc for every request and keep the requests."""

    def handle(request: httpx.Request) -> httpx.Response:
        """Record and answer."""
        seen.append(request)
        return httpx.Response(status, json=doc)

    return httpx.MockTransport(handle)


def make(provider: str, transport: httpx.BaseTransport) -> llm.Client:
    """A client for provider with a fake key."""
    return llm.Client(provider, "pinned-model", FAKE_KEY, CFG["http"], transport)


def test_groq_request_and_tool_call_answer() -> None:
    """Groq gets an OpenAI-style body with the pinned model, temperature, tools, tool results."""
    seen: list[httpx.Request] = []
    answer = {
        "choices": [
            {
                "message": {
                    "tool_calls": [
                        {"id": "x", "function": {"name": "read_file", "arguments": '{"path": "a"}'}}
                    ]
                },
                "finish_reason": "tool_calls",
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 3},
    }
    reply = make("groq", answering(answer, seen)).chat(
        CHAT, TOOLS, max_tokens=100, temperature=0, timeout_s=5
    )
    assert reply.tool_calls == (ToolCall("x", "read_file", {"path": "a"}),) and reply.text is None
    assert (reply.tokens_in, reply.tokens_out, reply.truncated) == (12, 3, False)
    req = seen[0]
    body = json.loads(req.content)
    assert str(req.url) == "https://api.groq.com/openai/v1/chat/completions"
    assert req.headers["authorization"] == f"Bearer {FAKE_KEY}"
    assert (body["model"], body["temperature"], body["max_tokens"]) == ("pinned-model", 0, 100)
    assert body["messages"][2]["tool_calls"][0]["function"] == {
        "name": "read_file",
        "arguments": '{"path": "app.js"}',
    }
    assert body["messages"][3] == {"role": "tool", "content": "file text", "tool_call_id": "c1"}
    assert body["tools"][0]["function"]["name"] == "read_file"


def test_gemini_request_and_text_answer() -> None:
    """Gemini gets systemInstruction, model/user roles and functionResponse parts; MAX_TOKENS is truncated."""
    seen: list[httpx.Request] = []
    answer = {
        "candidates": [{"content": {"parts": [{"text": '{"affected"'}]}, "finishReason": "MAX_TOKENS"}],
        "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 2},
    }
    reply = make("gemini", answering(answer, seen)).chat(
        CHAT, TOOLS, max_tokens=50, temperature=0, timeout_s=5
    )
    assert reply.text == '{"affected"' and reply.truncated and reply.tokens_in == 7
    req = seen[0]
    body = json.loads(req.content)
    assert (
        req.url.host == "generativelanguage.googleapis.com" and "pinned-model:generateContent" in req.url.path
    )
    assert req.headers["x-goog-api-key"] == FAKE_KEY and FAKE_KEY not in str(req.url)
    assert body["systemInstruction"] == {"parts": [{"text": "rules"}]}
    assert [c["role"] for c in body["contents"]] == ["user", "model", "user"]
    assert body["contents"][1]["parts"] == [
        {"functionCall": {"name": "read_file", "args": {"path": "app.js"}}}
    ]
    assert body["contents"][2]["parts"][0]["functionResponse"]["name"] == "read_file"
    assert body["generationConfig"] == {"temperature": 0, "maxOutputTokens": 50}


def test_deepseek_uses_its_own_endpoint() -> None:
    """DeepSeek shares the OpenAI wire format on api.deepseek.com."""
    seen: list[httpx.Request] = []
    answer = {"choices": [{"message": {"content": "{}"}, "finish_reason": "length"}]}
    reply = make("deepseek", answering(answer, seen)).chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
    assert str(seen[0].url) == "https://api.deepseek.com/chat/completions" and reply.truncated
    assert "tools" not in json.loads(seen[0].content)


def test_bad_tool_arguments_are_marked_for_refusal() -> None:
    """Arguments that are not a JSON object become {"_raw": ...}, which the harness refuses."""
    answer = {
        "choices": [{"message": {"tool_calls": [{"id": "x", "function": {"name": "f", "arguments": "[1"}}]}}]
    }
    reply = make("groq", answering(answer, [])).chat(CHAT, TOOLS, max_tokens=5, temperature=0, timeout_s=5)
    assert reply.tool_calls[0].args == {"_raw": "[1"}


@pytest.mark.parametrize(
    ("status", "doc"), [(500, {"error": f"echo {FAKE_KEY}"}), (200, {"unexpected": True})]
)
def test_errors_are_llm_errors_without_the_key_or_body(status: int, doc: dict[str, Any]) -> None:
    """An HTTP error or a malformed answer raises LlmError naming neither the key nor the answer body."""
    with pytest.raises(llm.LlmError) as e:
        make("groq", answering(doc, [], status)).chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
    assert FAKE_KEY not in str(e.value) and "echo" not in str(e.value)


def test_host_outside_the_allow_list_is_refused() -> None:
    """Provider hosts go through [http] allowed_hosts like every other request."""
    c = llm.Client("groq", "m", FAKE_KEY, {**CFG["http"], "allowed_hosts": ["registry.npmjs.org"]}, None)
    with pytest.raises(llm.LlmError, match="host not allowed"):
        c.chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)


def test_missing_key_is_nokey(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No GROQ_API_KEY in the environment or .env gives NoKey (agents not_run, R11)."""
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setattr(llm, "ENV_FILE", tmp_path / ".env")
    with pytest.raises(llm.NoKey, match="GROQ_API_KEY"):
        llm.client(CFG)


def test_key_is_read_from_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A KEY=VALUE line in .env is used when the environment has no key; quotes are stripped."""
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("# keys\nGEMINI_API_KEY = 'from-file'\nOTHER=x\n", encoding="utf-8")
    assert llm.read_key("GEMINI_API_KEY", env) == "from-file"
    monkeypatch.setattr(llm, "ENV_FILE", env)
    c = llm.client({**CFG, "agents": {**CFG["agents"], "provider": "gemini", "model": "gemini-x"}})
    assert (c.provider, c.model, c.key) == ("gemini", "gemini-x", "from-file") and "from-file" not in repr(c)


def limited(
    statuses: list[int], seen: list[httpx.Request], retry_after: str | None = "2"
) -> httpx.MockTransport:
    """Answer with the given statuses in order (429 with Retry-After), then a valid answer."""
    ok = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}

    def handle(request: httpx.Request) -> httpx.Response:
        """Record and answer the next status."""
        seen.append(request)
        status = statuses[len(seen) - 1] if len(seen) <= len(statuses) else 200
        headers = {"retry-after": retry_after} if status == 429 and retry_after else {}
        return httpx.Response(status, json=ok if status == 200 else {"error": {}}, headers=headers)

    return httpx.MockTransport(handle)


def test_rate_limit_waits_as_asked_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    """HTTP 429 with Retry-After 2 is waited out twice; the third answer is used (B-046)."""
    slept: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", slept.append)
    seen: list[httpx.Request] = []
    reply = make("groq", limited([429, 429], seen)).chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
    assert reply.text == "{}" and len(seen) == 3 and slept == [2.0, 2.0]


@pytest.mark.parametrize(
    ("statuses", "retry_after", "requests"),
    [
        ([429] * 9, "2", llm.RATE_LIMIT_RETRIES + 1),  # gives up after the retries
        ([429] * 9, "60", 2),  # a second 60 s wait would pass RATE_LIMIT_WAIT_S
        ([500], "2", 1),  # only 429 is retried
    ],
)
def test_rate_limit_retries_are_bounded(
    monkeypatch: pytest.MonkeyPatch, statuses: list[int], retry_after: str, requests: int
) -> None:
    """Retries stop at RATE_LIMIT_RETRIES or RATE_LIMIT_WAIT_S, and other errors are never retried."""
    monkeypatch.setattr(llm.time, "sleep", lambda _s: None)
    seen: list[httpx.Request] = []
    with pytest.raises(llm.LlmError, match="HTTP"):
        make("groq", limited(statuses, seen, retry_after)).chat(
            CHAT, [], max_tokens=5, temperature=0, timeout_s=5
        )
    assert len(seen) == requests


def test_rate_limit_without_retry_after_backs_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """With no Retry-After header the waits grow: 4 s, then 8 s."""
    slept: list[float] = []
    monkeypatch.setattr(llm.time, "sleep", slept.append)
    make("groq", limited([429, 429], [], None)).chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
    assert slept == [4.0, 8.0]


@pytest.mark.parametrize(
    ("code", "failures", "requests", "ok"),
    [
        ("tool_use_failed", 1, 2, True),
        ("tool_use_failed", 2, 2, False),
        ("output_parse_failed", 1, 2, True),
        ("invalid_request_error", 1, 1, False),
    ],
)
def test_tool_use_failed_is_retried_once(code: str, failures: int, requests: int, ok: bool) -> None:
    """A 400 for unparsable model output: one retry, then OutputRejected; others none; code only (B-048)."""
    seen: list[httpx.Request] = []
    failed = {"error": {"code": code, "message": f"echo {FAKE_KEY}", "failed_generation": "x"}}
    answer = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}

    def handle(request: httpx.Request) -> httpx.Response:
        """Fail the first `failures` requests with tool_use_failed, then answer."""
        seen.append(request)
        return httpx.Response(400, json=failed) if len(seen) <= failures else httpx.Response(200, json=answer)

    client = make("groq", httpx.MockTransport(handle))
    if ok:
        assert client.chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5).text == "{}"
    else:
        with pytest.raises(llm.LlmError, match=f"HTTP 400 {code}") as e:
            client.chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
        assert "echo" not in str(e.value) and FAKE_KEY not in str(e.value)
        # B-076: the harness retries without tools only on a rejected output
        assert isinstance(e.value, llm.OutputRejected) == (code in llm.OUTPUT_RETRY_CODES)
    assert len(seen) == requests


def test_each_role_gets_its_own_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Challenger uses challenger_model; no own model: the default; fallback needs one."""
    monkeypatch.setenv("GROQ_API_KEY", FAKE_KEY)
    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    agents = {**CFG["agents"], "model": "family-a", "challenger_model": "family-b", "fallback_model": ""}
    cfg = {**CFG, "agents": agents}
    assert (llm.client(cfg).model, llm.client(cfg, role="challenger").model) == ("family-a", "family-b")
    assert (
        llm.client({**cfg, "agents": {**agents, "challenger_model": ""}}, role="challenger").model
        == "family-a"
    )
    with pytest.raises(llm.LlmError, match="no fallback_model"):
        llm.client(cfg, role="fallback")
    fb = llm.client({**cfg, "agents": {**agents, "fallback_model": "gem"}}, role="fallback")
    assert (fb.provider, fb.model) == ("gemini", "gem")


def test_fallback_answers_when_the_primary_fails() -> None:
    """A failed primary request goes to the fallback; answered_by names the model that really answered."""
    ok = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}]}
    down = httpx.MockTransport(lambda r: httpx.Response(500, json={}))
    up = httpx.MockTransport(lambda r: httpx.Response(200, json=ok))
    gem = {"candidates": [{"content": {"parts": [{"text": "{}"}]}, "finishReason": "STOP"}]}
    gemini = httpx.MockTransport(lambda r: httpx.Response(200, json=gem))
    both = llm.Fallback(make("groq", down), make("gemini", gemini))
    reply = both.chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5)
    assert reply.answered_by == "gemini pinned-model" and (both.provider, both.model) == (
        "groq",
        "pinned-model",
    )
    fine = llm.Fallback(make("groq", up), make("gemini", gemini))
    assert fine.chat(CHAT, [], max_tokens=5, temperature=0, timeout_s=5).answered_by == "groq pinned-model"
    with pytest.raises(llm.LlmError):
        llm.Fallback(make("groq", down), make("deepseek", down)).chat(
            CHAT, [], max_tokens=5, temperature=0, timeout_s=5
        )
