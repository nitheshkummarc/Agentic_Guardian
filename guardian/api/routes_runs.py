"""Run routes: start a run in the worker; read runs, step files, events (SSE), evidence, raw and reports."""

import json
import re
import time
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, ValidationError

from guardian.api.routes_approval import RUN_ID, Name, run_or_404
from guardian.core import dbcache, llm, report, safety, sandbox, workspace
from guardian.core.models import AgentResult, RunMeta, S2Result, S3Result, S5Result
from guardian.core.workspace import Run
from guardian.steps import s1_intake, sequence

router = APIRouter()
STEP = re.compile(r"s[1-8]|plans")
# Seconds between reads of events.jsonl while a run is live.
POLL_S = 0.5


class RunRequest(BaseModel):
    """POST /runs body: what to analyse and who consents; unknown fields refused."""

    model_config = ConfigDict(extra="forbid")
    target: str
    consent_by: Name
    ref: str | None = None
    base_ref: str | None = None


def _worker(request: Request, run: Run, body: RunRequest) -> None:
    """Run every step on run; the runner records its own failure events, active marks it live meanwhile."""
    state = request.app.state
    state.active[run.id] = "running"
    try:
        state.runner(
            body.target,
            consent_by=body.consent_by,
            cfg=state.cfg,
            ref=body.ref,
            base_ref=body.base_ref,
            run=run,
        )
    except Exception as e:  # noqa: BLE001 - a crash before the runner's own handling still ends the run
        workspace.append_event(
            run,
            {
                "event": "run_finished",
                "status": "failed",
                "seconds": 0.0,
                "error": f"{type(e).__name__}: {e}",
            },
        )
    finally:
        state.active.pop(run.id, None)


@router.post("/runs", status_code=202)
def start_run(body: RunRequest, request: Request) -> dict[str, str]:
    """Check the target (no fetch), make the run folder and queue it; 422 for a refused target."""
    cfg = request.app.state.cfg
    try:
        s1_intake.classify(body.target, cfg["sources"]["allow"])
    except (safety.SafetyError, FileNotFoundError, ValueError) as e:
        raise HTTPException(422, str(e)) from None
    run = workspace.new_run(request.app.state.runs_dir)
    request.app.state.active[run.id] = "queued"
    workspace.append_event(
        run,
        {
            "event": "run_queued",
            "target": body.target,
            "ref": body.ref,
            "base_ref": body.base_ref,
            "consent_by": body.consent_by,
        },
    )
    request.app.state.worker.submit(_worker, request, run, body)
    return {"id": run.id}


def _meta(root: Path) -> RunMeta | None:
    """Return run.json, None before s1 writes it."""
    path = root / "run.json"
    return RunMeta.model_validate_json(path.read_text(encoding="utf-8")) if path.is_file() else None


def state_of(run_id: str, events: list[dict[str, Any]], meta: RunMeta | None, active: dict[str, str]) -> str:
    """Return queued, running, finished, failed, interrupted (no live worker, no end) or incomplete."""
    if run_id in active:
        return active[run_id]
    done = [e for e in events if e["event"] == "run_finished"]
    if done:
        return str(done[-1]["status"])
    if events or meta is None:
        return "interrupted"
    return "finished" if "s8" in meta.steps else "incomplete"


def summary(root: Path, active: dict[str, str]) -> dict[str, Any]:
    """Return one run's id, target, times, state, and per-step status, counts and summary."""
    events = workspace.read_events(root)
    meta = _meta(root)
    steps: dict[str, dict[str, Any]] = {s: {"status": st} for s, st in (meta.steps if meta else {}).items()}
    current = None
    for e in events:
        if e["event"] == "step_started":
            current = e["step"]
        elif e["event"] == "step_finished":
            steps[e["step"]] = {
                k: e[k] for k in ("status", "seconds", "counts", "summary", "notes") if k in e
            }
            current = None if current == e["step"] else current
    # A step rerun later (guardian step s6) updates run.json, not the events: run.json wins.
    for step, st in (meta.steps if meta else {}).items():
        if steps[step]["status"] != st:
            steps[step] = {"status": st}
    for step, line in steps.items():
        if "summary" not in line:
            line.update(_described(root, step))
    queued = next((e for e in events if e["event"] == "run_queued"), {})
    state = state_of(root.name, events, meta, active)
    return {
        "id": root.name,
        "target": meta.target if meta and meta.target else queued.get("target"),
        "ref": queued.get("ref"),
        "consent_by": queued.get("consent_by"),
        "created": datetime.strptime(root.name.split("-")[0], "%Y%m%dT%H%M%SZ")
        .replace(tzinfo=UTC)
        .isoformat(),
        "state": state,
        "current_step": current if state == "running" else None,
        "steps": steps,
        "events": len(events) > 0,
    }


# (step file, mtime) -> counts and summary: the run list reads each older run's files once.
_DESCRIBED: dict[tuple[str, int], tuple[dict[str, int], str]] = {}


def _described(root: Path, step: str) -> dict[str, Any]:
    """Return counts and summary from steps/<step>.json for a step with no event; {} if unreadable."""
    f = root / "steps" / f"{step}.json"
    if step not in sequence.MODELS or not f.is_file():
        return {}
    key = (str(f), f.stat().st_mtime_ns)
    if key not in _DESCRIBED:
        try:
            r = sequence.MODELS[step].model_validate_json(f.read_bytes())
        except ValidationError:
            return {}
        _DESCRIBED[key] = sequence.describe(step, r)
    counts, line = _DESCRIBED[key]
    return {"counts": counts, "summary": line}


@router.get("/runs")
def list_runs(request: Request) -> list[dict[str, Any]]:
    """Return every run under runs/, newest first."""
    root: Path = request.app.state.runs_dir
    if not root.is_dir():
        return []
    folders = sorted(
        (p for p in root.iterdir() if RUN_ID.fullmatch(p.name) and (p / "steps").is_dir()), reverse=True
    )
    return [summary(p, request.app.state.active) for p in folders]


@router.get("/runs/{run_id}")
def get_run(run_id: str, request: Request) -> dict[str, Any]:
    """Return one run's summary; 404 for an unknown or malformed id."""
    return summary(run_or_404(request, run_id).root, request.app.state.active)


@router.get("/runs/{run_id}/steps/{step}")
def get_step(run_id: str, step: str, request: Request) -> Response:
    """Return steps/<step>.json as stored; 404 before the step has written it."""
    run = run_or_404(request, run_id)
    path = run.root / "steps" / f"{step}.json"
    if not STEP.fullmatch(step) or not path.is_file():
        raise HTTPException(404, "step has no result yet")
    return Response(path.read_bytes(), media_type="application/json")


def _sse(event: dict[str, Any]) -> str:
    """Format one event as a server-sent event block."""
    return f"event: {event['event']}\ndata: {json.dumps(event, sort_keys=True)}\n\n"


def stream(root: Path, active: dict[str, str], poll_s: float = POLL_S) -> Iterator[str]:
    """Yield events.jsonl events in file order until run_finished; older runs replay run.json."""
    if not (root / workspace.EVENTS).is_file() and root.name not in active:
        meta = _meta(root)
        for step, status in (meta.steps if meta else {}).items():
            yield _sse({"event": "step_finished", "step": step, "status": status})
        yield _sse(
            {"event": "run_finished", "status": "finished" if meta and "s8" in meta.steps else "incomplete"}
        )
        return
    seen = 0
    while True:
        events = workspace.read_events(root)
        yield from (_sse(e) for e in events[seen:])
        seen = len(events)
        if any(e["event"] == "run_finished" for e in events):
            return
        if root.name not in active:
            yield _sse({"event": "run_interrupted"})
            return
        time.sleep(poll_s)


@router.get("/runs/{run_id}/events")
def events(run_id: str, request: Request) -> StreamingResponse:
    """Stream the run's events as text/event-stream, from the first, closing after run_finished."""
    run = run_or_404(request, run_id)
    return StreamingResponse(
        stream(run.root, request.app.state.active),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/runs/{run_id}/paths")
def get_paths(run_id: str, request: Request, purl: str | None = None) -> dict[str, list[str]]:
    """Return the shortest dependency path (core/report.py paths) to purl, else to each purl s3 names."""
    run = run_or_404(request, run_id)
    if not (run.root / "steps" / "s2.json").is_file():
        raise HTTPException(404, "no inventory yet")
    s2 = run.read_step("s2", S2Result)
    if purl is not None:
        wanted = {purl}
    elif (run.root / "steps" / "s3.json").is_file():
        s3 = run.read_step("s3", S3Result)
        wanted = {v.purl for v in s3.vulns} | {g.purl for g in s3.signals if g.purl}
    else:
        wanted = set()
    found = report.paths([c.purl for c in s2.components], s2.edges)
    return {w: found.get(w, []) for w in sorted(wanted)}


@router.get("/runs/{run_id}/evidence/{eid}")
def get_evidence(run_id: str, eid: str, request: Request) -> dict[str, Any]:
    """Return one evidence.jsonl record; 404 for an unknown id."""
    run = run_or_404(request, run_id)
    path = run.root / "evidence.jsonl"
    if path.is_file():
        for line in path.read_text(encoding="utf-8").splitlines():
            rec: dict[str, Any] = json.loads(line)
            if rec["id"] == eid:
                return rec
    raise HTTPException(404, "no such evidence")


@router.get("/runs/{run_id}/raw/{name:path}")
def get_raw(run_id: str, name: str, request: Request) -> FileResponse:
    """Return one file under raw/ (tool output as written once); 404 outside raw/ or missing."""
    run = run_or_404(request, run_id)
    try:
        path = run.raw_path(name)
    except ValueError:
        raise HTTPException(404, "no such raw file") from None
    if not path.is_file():
        raise HTTPException(404, "no such raw file")
    media = "text/plain; charset=utf-8" if path.suffix in {".log", ".diff", ".txt"} else None
    return FileResponse(path, media_type=media)


@router.get("/runs/{run_id}/report.{ext}")
def get_report(run_id: str, ext: str, request: Request) -> FileResponse:
    """Return report.html or report.json; 404 before s8 has written it."""
    run = run_or_404(request, run_id)
    path = run.root / f"report.{ext}"
    if ext not in {"html", "json"} or not path.is_file():
        raise HTTPException(404, "no report yet")
    return FileResponse(path)


def _model_roles(agents: dict[str, Any]) -> list[dict[str, str]]:
    """Return each agent role's configured provider and model; the fallback only when its model is set."""
    roles = [{"role": "default", "provider": agents["provider"], "model": agents["model"]}]
    if agents.get("challenger_model"):
        roles.append(
            {
                "role": "challenger",
                "provider": agents.get("challenger_provider") or agents["provider"],
                "model": agents["challenger_model"],
            }
        )
    if agents.get("fallback_model"):
        roles.append(
            {"role": "fallback", "provider": agents["fallback_provider"], "model": agents["fallback_model"]}
        )
    return roles


def tokens_today(runs_dir: Path, today: date) -> list[dict[str, Any]]:
    """Sum agent calls and tokens per provider and model over today's (UTC) runs from their steps/s5.json."""
    totals: dict[tuple[str, str], dict[str, Any]] = {}
    day = f"{today:%Y%m%d}T"
    folders = runs_dir.glob(f"{day}*") if runs_dir.is_dir() else []
    for root in folders:
        path = root / "steps" / "s5.json"
        if not path.is_file():
            continue
        s5 = S5Result.model_validate_json(path.read_text(encoding="utf-8"))
        calls: list[AgentResult] = [r for o in s5.opinions for r in o.calls()]
        calls += [r for i in s5.inspections for r in i.calls()] + [r.review for r in s5.reviews]
        for r in calls:
            if r.status == "not_run" or r.model is None:
                continue
            t = totals.setdefault(
                (str(r.provider), r.model),
                {"provider": r.provider, "model": r.model, "calls": 0, "tokens_in": 0, "tokens_out": 0},
            )
            t["calls"] += 1
            t["tokens_in"] += r.usage.tokens_in
            t["tokens_out"] += r.usage.tokens_out
    return sorted(totals.values(), key=lambda t: (t["provider"], t["model"]))


@router.get("/settings")
def settings(request: Request) -> dict[str, Any]:
    """Return providers with key presence (never a value), models, tokens used today, PR and Docker."""
    cfg = request.app.state.cfg
    agents = cfg["agents"]
    roles = _model_roles(agents)
    providers = [
        {
            "provider": name,
            "key_var": p.key_var,
            "present": llm.read_key(p.key_var) is not None,
            "roles": [r["role"] for r in roles if r["provider"] == name],
        }
        for name, p in llm.PROVIDERS.items()
    ]
    return {
        "providers": providers,
        "roles": roles,
        "limits": {
            k: agents[k] for k in ("triage_top_n", "inspect_max", "review_max", "challenge_max", "budget_s")
        },
        "tokens_today": tokens_today(request.app.state.runs_dir, datetime.now(UTC).date()),
        "pr_enabled": bool(cfg["pr"]["enabled"]),
        "docker": sandbox.find_docker() is not None,
        "sources_allow": cfg["sources"]["allow"],
    }


@router.get("/preflight")
def preflight(target: str, request: Request) -> dict[str, Any]:
    """Return what a run on target would fetch and send, from config alone; nothing is fetched here."""
    cfg = request.app.state.cfg
    try:
        kind = s1_intake.classify(target, cfg["sources"]["allow"])
    except (safety.SafetyError, FileNotFoundError, ValueError) as e:
        return {"ok": False, "error": str(e), "fetch": [], "send": []}
    fetch = []
    if kind == "git":
        fetch.append({"what": "a clone of the repository", "host": urlsplit(target).hostname})
    scan = cfg["scanners"]
    snap = dbcache.select(
        workspace.ROOT / scan["db_cache"], datetime.now(UTC).date(), scan["db_max_age_days"]
    )
    fetch.append(
        {
            "what": "vulnerability databases (OSV, Grype)",
            "host": f"cached snapshot {snap.name}"
            if snap
            else "download: no snapshot within db_max_age_days",
        }
    )
    if cfg["intel"]["kev"]:
        fetch.append({"what": "CISA KEV catalogue", "host": "www.cisa.gov"})
    if cfg["intel"]["epss"]:
        fetch.append({"what": "EPSS scores for the advisories found", "host": "api.first.org"})
    send = [
        {
            "what": "public package names and versions, for registry metadata (D63)",
            "host": ", ".join(urlsplit(u).hostname or u for u in cfg["registries"].values()),
        }
    ]
    agents = cfg["agents"]
    # No agent call when every cap is 0, so nothing goes to a model.
    calls = agents["triage_top_n"] + agents["inspect_max"] + agents["review_max"]
    for r in _model_roles(agents) if calls else []:
        if llm.read_key(llm.PROVIDERS[r["provider"]].key_var) is not None:
            host = urlsplit(llm.PROVIDERS[r["provider"]].url).hostname
            send.append(
                {
                    "what": f"masked code excerpts and findings to {r['model']} ({r['role']} agents)",
                    "host": host or "",
                }
            )
    return {"ok": True, "kind": kind, "fetch": fetch, "send": send}
