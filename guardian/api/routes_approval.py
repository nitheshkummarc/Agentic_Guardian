"""Gate A1 and A2 routes: the only code that records an approval (design rule 6), each with an audit event."""

import re
import threading
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import AfterValidator, BaseModel, ConfigDict

from guardian.core import audit, workspace
from guardian.core.models import Approval, Decision, Plan, PlanSet, PlansResult
from guardian.core.workspace import Run
from guardian.steps import gate_a

router = APIRouter()
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{4}")
# One writer at a time: FastAPI runs sync routes in a thread pool.
_LOCK = threading.Lock()


def _named(v: str) -> str:
    """Refuse a blank name: every approval and every consent carries who gave it."""
    if not v.strip():
        raise ValueError("a name is required")
    return v.strip()


# A person's name, stripped; blank refused.
Name = Annotated[str, AfterValidator(_named)]


class Body(BaseModel):
    """Common decision fields: unknown fields refused, a non-blank name required."""

    model_config = ConfigDict(extra="forbid")
    name: Name


class PlanDecision(Body):
    """A1: decide one plan by the plan_hash the reviewer saw."""

    plan_hash: str
    decision: Literal["approve", "reject", "defer", "acknowledge"]


class SetDecision(Body):
    """A2: decide one set by the set_hash the reviewer saw."""

    set_hash: str
    decision: Literal["approve", "reject"]


def run_or_404(request: Request, run_id: str) -> Run:
    """Return the run, 404 for a malformed or unknown id (no path from the URL reaches the disk)."""
    if not RUN_ID.fullmatch(run_id):
        raise HTTPException(404, "no such run")
    try:
        return workspace.open_run(request.app.state.runs_dir, run_id)
    except FileNotFoundError:
        raise HTTPException(404, "no such run") from None


def _plans(run: Run) -> list[Plan]:
    """Return steps/plans.json plans; 409 when the plan step has not run."""
    if not (run.root / "steps" / "plans.json").is_file():
        raise HTTPException(409, "no plans: run the pipeline first")
    return run.read_step("plans", PlansResult).plans


def _record(
    run: Run, gate: Literal["A1", "A2"], target: str, digest: str, decision: Decision, by: str
) -> Approval:
    """Append the decision to approvals.json and the audit chain."""
    a = Approval(gate=gate, target=target, hash=digest, decision=decision, by=by, at=datetime.now(UTC))
    approvals = gate_a.read_approvals(run)
    approvals.decisions.append(a)
    workspace.write_atomic(run.root / gate_a.APPROVALS, approvals.model_dump_json(indent=2).encode("utf-8"))
    event = {
        "event": "approval",
        "gate": gate,
        "target": target,
        "hash": digest,
        "decision": decision,
        "by": by,
    }
    audit.append(run.root / "audit.jsonl", event)
    return a


@router.get("/runs/{run_id}/gates")
def gates(run_id: str, request: Request) -> dict[str, Any]:
    """Return plans, conflicts, standing decisions and sets: what A1 and A2 show."""
    run = run_or_404(request, run_id)
    plans = _plans(run)
    now = gate_a.standing(gate_a.read_approvals(run))
    sets_root = run.raw_path(gate_a.SETS)
    sets = [gate_a.read_set(run, p.name) for p in sorted(sets_root.glob("A*"))] if sets_root.is_dir() else []
    return {
        "plans": [p.model_dump() for p in plans],
        "conflicts": gate_a.conflicts(plans),
        "decisions": [a.model_dump(mode="json") for a in now.values()],
        "sets": [s.model_dump(mode="json", exclude={"files"}) for s in sets],
    }


@router.post("/runs/{run_id}/plans/{plan_id}/decision")
def decide_plan(run_id: str, plan_id: str, body: PlanDecision, request: Request) -> dict[str, Any]:
    """A1: record a decision on one plan; refused for a changed hash, a manual approve or a conflict."""
    run = run_or_404(request, run_id)
    with _LOCK:
        plans = _plans(run)
        plan = next((p for p in plans if p.id == plan_id), None)
        if plan is None:
            raise HTTPException(404, "no such plan")
        if body.plan_hash != plan.plan_hash:
            raise HTTPException(409, "plan changed: plan_hash differs")
        if plan.kind == "manual" and body.decision != "acknowledge":
            raise HTTPException(409, "manual plans can only be acknowledged")
        if plan.kind == "actionable" and body.decision == "acknowledge":
            raise HTTPException(422, "acknowledge is for manual plans")
        if body.decision == "approve":
            approved = {p.id for p in gate_a.approved_plans(plans, gate_a.read_approvals(run))}
            for pair in gate_a.conflicts(plans):
                other = pair[1] if pair[0] == plan_id else pair[0] if pair[1] == plan_id else None
                if other in approved:
                    raise HTTPException(409, f"conflicts with approved plan {other}")
        return _record(run, "A1", plan_id, plan.plan_hash, body.decision, body.name).model_dump(mode="json")


@router.post("/runs/{run_id}/sets")
def make_set(run_id: str, request: Request) -> dict[str, Any]:
    """Build the A2 set from the A1-approved plans (not an approval); its status says if A2 may approve it."""
    run = run_or_404(request, run_id)
    with _LOCK:
        try:
            s = gate_a.build_set(run, request.app.state.cfg, request.app.state.registry)
        except gate_a.GateError as e:
            raise HTTPException(409, str(e)) from None
    return _set_view(run, s)


@router.get("/runs/{run_id}/sets/{set_id}")
def get_set(run_id: str, set_id: str, request: Request) -> dict[str, Any]:
    """Return one set with its combined diff (lockfile included) and set_hash."""
    run = run_or_404(request, run_id)
    return _set_view(run, _set(run, set_id))


@router.post("/runs/{run_id}/sets/{set_id}/decision")
def decide_set(run_id: str, set_id: str, body: SetDecision, request: Request) -> dict[str, Any]:
    """A2: record a decision on a set; refused for a changed set, an unprepared lockfile or a withdrawn A1."""
    run = run_or_404(request, run_id)
    with _LOCK:
        s = _set(run, set_id)
        if body.set_hash != s.set_hash or gate_a.stored_hash(run, s) != s.set_hash:
            raise HTTPException(409, "set changed: set_hash differs")
        if body.decision == "approve":
            if s.status != "prepared":
                raise HTTPException(409, f"set cannot be approved: {s.status.replace('_', ' ')}")
            current = {
                p.id: p.plan_hash for p in gate_a.approved_plans(_plans(run), gate_a.read_approvals(run))
            }
            if any(current.get(p.id) != p.plan_hash for p in s.plans):
                raise HTTPException(409, "a plan in this set is no longer approved at A1")
        return _record(run, "A2", set_id, s.set_hash, body.decision, body.name).model_dump(mode="json")


def _set(run: Run, set_id: str) -> PlanSet:
    """Return the set, 404 for a malformed or unknown id."""
    if not re.fullmatch(r"A\d{4}", set_id):
        raise HTTPException(404, "no such set")
    try:
        return gate_a.read_set(run, set_id)
    except gate_a.GateError:
        raise HTTPException(404, "no such set") from None


def _set_view(run: Run, s: PlanSet) -> dict[str, Any]:
    """Return the set record with its patch text."""
    patch = (gate_a.set_dir(run, s.id) / "patch.diff").read_text(encoding="utf-8")
    return {**s.model_dump(mode="json"), "diff": patch}
