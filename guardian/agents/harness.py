"""run_agent(spec, task, env): the only way agent work calls a model; enforces R2 to R7 and R10 to R13."""

import json
import secrets
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import asdict, dataclass, field
from typing import Any

from guardian.agents import claims, guards, knowledge, recorder, schemas, tools
from guardian.agents.specs import GENERIC_TOOLS, AgentSpec
from guardian.core.base import AgentTool, ToolRefused
from guardian.core.context import Ctx
from guardian.core.llm import LlmError, Message, Model, OutputRejected, Reply, ToolSpec
from guardian.core.models import AgentResult, AgentUsage
from guardian.core.plugins import Registry

REPAIR = "Your answer was rejected ({reason}). Reply with only the JSON object the instructions describe."
FINAL = "No tool calls are left. Give your final answer now: only the JSON object the instructions describe."


@dataclass
class Env:
    """Where agents run: the run context, plugins, the model (None: not_run, why_not says why), limits."""

    ctx: Ctx
    registry: Registry
    model: Model | None
    agents: Mapping[str, Any]
    deadline: float
    why_not: str = ""
    # Per-agent models by spec name (the Challenger on another family); others use model.
    models: Mapping[str, Model] = field(default_factory=dict)


@dataclass(frozen=True)
class Task:
    """One agent job: the finding, its inputs (untrusted text included) and the evidence it may cite."""

    finding: str
    purl: str | None
    inputs: Mapping[str, Any]
    evidence: frozenset[str]
    # Record name suffix, e.g. "rebuttal": one record file per agent call.
    label: str = ""


@dataclass
class _Call:
    """Mutable state of one agent call."""

    messages: list[Message] = field(default_factory=list)
    allowed: set[str] = field(default_factory=set)
    refused: list[str] = field(default_factory=list)
    called: list[str] = field(default_factory=list)
    answered: list[str] = field(default_factory=list)
    masked: int = 0


def run_agent(spec: AgentSpec, task: Task, env: Env) -> AgentResult:
    """Run one agent on one task; any failure stays in this result (R11) and is recorded and audited."""
    model = env.models.get(spec.name, env.model) if env.model is not None else None
    res = AgentResult(
        agent=spec.name,
        finding=task.finding,
        status="not_run",
        provider=getattr(model, "provider", None),
        model=getattr(model, "model", None),
    )
    if model is None:
        res.note = env.why_not or "no model configured"
        return res
    call = _Call(allowed=set(task.evidence))
    budget = guards.Budget.from_config(env.agents, env.deadline)
    try:
        _run(spec, task, env, model, call, budget, res)
    except guards.BudgetHit as e:
        res.status, res.data, res.note = "budget", None, str(e)
    except guards.Blocked as e:
        res.status, res.data, res.note = "blocked", None, str(e)
    except LlmError as e:
        res.status, res.data, res.note = "failed", None, str(e)
    except Exception as e:  # noqa: BLE001 - R11: one agent's failure never stops the stage
        res.status, res.data, res.note = "failed", None, f"{type(e).__name__}: {e}"
    res.masked, res.refused_tools, res.answered_by = call.masked, call.refused, call.answered
    res.usage = AgentUsage(
        turns=budget.turns,
        tool_calls=budget.tool_calls,
        tokens_in=budget.tokens_in,
        tokens_out=budget.tokens_out,
    )
    name = spec.name + (f"_{task.label}" if task.label else "")
    res.record = recorder.record(
        env.ctx.run,
        task.finding,
        name,
        {
            "result": res.model_dump(exclude={"record"}),
            "temperature": env.agents["temperature"],
            "messages": [asdict(m) for m in call.messages],
        },
    )
    recorder.audit_event(
        env.ctx.run,
        {
            "event": "agent_call",
            "agent": name,
            "finding": task.finding,
            "provider": res.provider,
            "model": res.model,
            "prompt_hash": recorder.request_hash(str(res.provider), str(res.model), call.messages),
            "tools": call.called,
            "status": res.status,
            "dropped_claims": len(res.dropped_claims),
            "masked": res.masked,
            "refused_tools": len(res.refused_tools),
            "answered_by": res.answered_by,
        },
    )
    return res


def _run(
    spec: AgentSpec, task: Task, env: Env, model: Model, call: _Call, budget: guards.Budget, res: AgentResult
) -> None:
    """Wrap, mask, loop over model turns and tool calls, gate the schema, check claims; fills res."""
    boundary = f"DATA-{secrets.token_hex(8)}"
    payload = json.dumps(
        {
            "knowledge": knowledge.pack(env.registry, task.purl),
            "task": task.inputs,
            "evidence": {e: _describe(env, e) for e in sorted(task.evidence)},
        },
        indent=1,
        sort_keys=True,
    )
    while boundary in payload:  # the data must not be able to close its own wrapper
        boundary = f"DATA-{secrets.token_hex(8)}"
    user, call.masked = guards.egress(f"<<{boundary}>>\n{payload}\n<<{boundary}>>")
    call.messages += [Message("system", spec.prompt(boundary)), Message("user", user)]
    vendor = {d for p in env.registry.plugins.values() for d in p.vendor_dirs}
    table = {t.name: t for t in tools.generic(call.allowed, vendor)}
    if spec.plugin_tools:
        table.update({t.name: t for t in knowledge.plugin_tools(env.registry, env.ctx, task.purl)})
    allowed = spec.tools | ({n for n in table if n not in GENERIC_TOOLS} if spec.plugin_tools else set())
    offered = [
        ToolSpec(t.name, t.description, t.parameters) for n, t in sorted(table.items()) if n in allowed
    ]
    max_tokens, temperature = int(env.agents["max_output_tokens"]), float(env.agents["temperature"])

    rejected = False
    while True:
        # Last turn, no tool calls left or a rejected output: withdraw the tools, ask for the answer (B-049).
        final = rejected or budget.turns == budget.max_turns - 1 or budget.tool_calls >= budget.max_tool_calls
        if final and call.messages[-1].content != FINAL:
            call.messages.append(Message("user", FINAL))
        try:
            reply = model.chat(
                call.messages,
                [] if final else offered,
                max_tokens=max_tokens,
                temperature=temperature,
                timeout_s=budget.turn(call.messages),
            )
        except OutputRejected:
            if final:
                raise
            # Usually the answer sent as a call to a tool that does not exist (B-076).
            rejected = True
            continue
        budget.used(reply)
        _answered(call, reply)
        if not reply.tool_calls:
            text = reply.text or ""
            call.messages.append(Message("assistant", text))
            break
        if final:
            raise guards.BudgetHit(
                f"no answer by the last turn (max_turns {budget.max_turns}, tool calls {budget.tool_calls})"
            )
        call.messages.append(Message("assistant", reply.text or "", reply.tool_calls))
        for tc in reply.tool_calls:
            budget.tool()
            call.called.append(tc.name)
            content = _tool(env, table, allowed, tc.name, tc.args, call)
            call.messages.append(Message("tool", content, tool_call_id=tc.id, name=tc.name))

    out, reason = schemas.parse(spec.schema, text)
    if out is None:
        call.messages.append(Message("user", REPAIR.format(reason=reason)))
        try:
            reply = model.chat(
                call.messages,
                [],
                max_tokens=max_tokens,
                temperature=temperature,
                timeout_s=budget.turn(call.messages),
            )
            budget.used(reply)
            _answered(call, reply)
        except guards.BudgetHit as e:
            res.status, res.note = "invalid", f"{reason}; no turn left to repair ({e})"
            return
        call.messages.append(Message("assistant", reply.text or ""))
        out, reason = schemas.parse(spec.schema, None if reply.tool_calls else reply.text)
        if out is None:
            res.status, res.note = "invalid", f"{reason} after one repair attempt"
            return

    found = getattr(out, "claims", [])
    checked = claims.check(found, call.allowed, env.ctx.evidence, safety=spec.safety(out, task.inputs))
    data = out.model_dump()
    data["claims"] = [c.model_dump() for c in checked.kept]
    if not checked.kept:
        data.update(spec.unclear)
    res.data, res.dropped_claims = data, checked.dropped
    res.status = "masked" if call.masked else "ok"


def _tool(
    env: Env,
    table: Mapping[str, AgentTool],
    allowed: AbstractSet[str],
    name: str,
    args: dict[str, Any],
    call: _Call,
) -> str:
    """Run one allowed tool, mask its output, store it as evidence; a refusal is reported to the model."""
    try:
        guards.allow(name, allowed)
        if "_raw" in args:
            raise guards.Refused("arguments must be a JSON object")
        out = table[name].run(env.ctx, args)
    except ToolRefused as e:
        call.refused.append(f"{name}: {e}")
        return f"refused: {e}"
    except Exception as e:  # noqa: BLE001 - a broken tool is reported to the model, not raised
        call.refused.append(f"{name}: failed ({type(e).__name__})")
        return f"tool failed: {type(e).__name__}"
    text, n = guards.egress(guards.cap(out.text))
    call.masked += n
    if out.ref is None:
        return text
    with recorder.LOCK:
        eid = env.ctx.evidence.add(
            "agent_tool",
            out.ref,
            {"tool": name, "text": text, "self_description": out.self_description, "numbered": out.numbered},
        )
    call.allowed.add(eid)
    return f"[evidence {eid}]\n{text}"


def _describe(env: Env, eid: str) -> str:
    """Return "kind ref" for an evidence id the task may cite, or "missing"."""
    try:
        rec = env.ctx.evidence.get(eid)
    except KeyError:
        return "missing"
    return f"{rec['kind']} {rec['ref']}"


def _answered(call: _Call, reply: Reply) -> None:
    """Note which model answered, once per model, in order of first use."""
    if reply.answered_by and reply.answered_by not in call.answered:
        call.answered.append(reply.answered_by)
