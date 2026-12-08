"""Step order of one run (s1 to s8, plans before s5) with progress events in runs/<id>/events.jsonl."""

import time
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import Any

from guardian.core import pipeline, plugins, sandbox, workspace
from guardian.core.models import (
    PlansResult,
    S1Result,
    S2Result,
    S3Result,
    S4Result,
    S5Result,
    S6Result,
    S8Result,
    StepStatus,
)
from guardian.core.workspace import Run
from guardian.steps import (
    s1_intake,
    s2_inventory,
    s3_risks,
    s4_prioritise,
    s5_investigate,
    s5_plans,
    s6_sandbox,
    s8_report,
)

STEPS = ("s1", "s2", "s3", "s4", "plans", "s5", "s6", "s8")
# The result model each step writes to steps/<step>.json.
MODELS: dict[str, type[Any]] = {
    "s1": S1Result,
    "s2": S2Result,
    "s3": S3Result,
    "s4": S4Result,
    "plans": PlansResult,
    "s5": S5Result,
    "s6": S6Result,
    "s8": S8Result,
}
Emit = Callable[[dict[str, Any]], None]
# One step's work: returns (status, int counts, one-line summary, notes).
Work = Callable[[], tuple[StepStatus, dict[str, int], str, list[str]]]


def run_all(
    target: str,
    *,
    consent_by: str,
    cfg: dict[str, Any],
    ref: str | None = None,
    base_ref: str | None = None,
    runs_dir: Path = workspace.RUNS,
    run: Run | None = None,
    emit: Emit | None = None,
) -> tuple[Run, dict[str, StepStatus]]:
    """Run every step on target and return the run and each step's status; a raising step skips to s8."""
    if run is None:
        s1_intake.classify(target, cfg["sources"]["allow"])
        run = workspace.new_run(runs_dir)
    reg = plugins.discover(enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"])
    statuses: dict[str, StepStatus] = {}
    started = time.monotonic()

    def send(event: dict[str, Any]) -> None:
        """Write event to the run and pass it to emit."""
        rec = workspace.append_event(run, event)
        if emit is not None:
            emit(rec)

    def s1() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s1 intake on the pre-made run."""
        _, r = s1_intake.intake(
            target, consent_by=consent_by, cfg=cfg, registry=reg, ref=ref, base_ref=base_ref, run=run
        )
        return r.status, *describe("s1", r), r.notes

    def s2() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s2 inventory."""
        r = s2_inventory.inventory(run, cfg, reg)
        return r.status, *describe("s2", r), r.notes

    def s3() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s3 risks."""
        r = s3_risks.risks(run, cfg, registry=reg)
        return r.status, *describe("s3", r), r.notes

    def s4() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s4 prioritise."""
        r = s4_prioritise.prioritise(run, cfg, registry=reg)
        return r.status, *describe("s4", r), r.notes

    def plans() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """Plans before the agents: the Upgrade Reviewer reads them; never the reverse (R8, D74)."""
        r = s5_plans.plans(run, cfg, reg)
        return r.status, *describe("plans", r), r.notes

    def s5() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s5 investigate with the configured models."""
        model, why_not = s5_investigate.default_model(cfg)
        r = s5_investigate.investigate(run, cfg, reg, model, why_not, s5_investigate.role_models(cfg))
        return r.status, *describe("s5", r), r.notes

    def s6() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s6 waits for Gate A2; it runs later from the API or guardian step s6."""
        why = "waiting for Gate A2: no set approved yet" + (
            "; Docker not installed" if sandbox.find_docker() is None else ""
        )
        r = s6_sandbox.not_run(run, why)
        return r.status, {}, why, r.notes

    def s8() -> tuple[StepStatus, dict[str, int], str, list[str]]:
        """s8 report: always runs."""
        r = s8_report.report(run)
        return r.status, *describe("s8", r), r.notes

    work: dict[str, Work] = {
        "s1": s1,
        "s2": s2,
        "s3": s3,
        "s4": s4,
        "plans": plans,
        "s5": s5,
        "s6": s6,
        "s8": s8,
    }
    broken: str | None = None
    for step in STEPS:
        if broken is not None and step != "s8":
            statuses[step] = "not_run"
            pipeline.record_status(run, step, "not_run")
            send(
                {
                    "event": "step_finished",
                    "step": step,
                    "status": "not_run",
                    "seconds": 0.0,
                    "counts": {},
                    "summary": f"skipped: {broken} failed",
                    "notes": [],
                }
            )
            continue
        send({"event": "step_started", "step": step})
        t0 = time.monotonic()
        try:
            status, counts, summary, notes = work[step]()
        except Exception as e:  # noqa: BLE001 - s8 still runs; the error is recorded, never hidden
            status, counts, summary = "failed", {}, f"{type(e).__name__}: {e}"
            notes = [traceback.format_exc(limit=3).strip().splitlines()[-1]]
            broken = broken or step
            pipeline.record_status(run, step, "failed", target=target)
        statuses[step] = status
        send(
            {
                "event": "step_finished",
                "step": step,
                "status": status,
                "seconds": round(time.monotonic() - t0, 2),
                "counts": counts,
                "summary": summary,
                "notes": notes,
            }
        )
    send(
        {
            "event": "run_finished",
            "status": "failed" if broken else "finished",
            "seconds": round(time.monotonic() - started, 2),
        }
    )
    return run, statuses


def describe(step: str, r: Any) -> tuple[dict[str, int], str]:
    """Return a step result's headline counts and one-line summary, for events and older runs alike."""
    if step == "s1":
        commit = r.snapshot.commit if r.snapshot else None
        counts = {"manifests": len(r.manifests), "files": r.files_seen, "conflicts": len(r.conflicts)}
        return counts, f"{len(r.manifests)} manifests routed, commit {commit}"
    if step == "s2":
        counts = {"components": len(r.components), "edges": len(r.edges), "gaps": len(r.gaps)}
        return counts, f"{counts['components']} components, {counts['edges']} edges, {counts['gaps']} gaps"
    if step == "s3":
        counts = {
            "vulns": len(r.vulns),
            "advisories": r.counts.get("advisories", 0),
            "secrets": len(r.secrets),
            "signals": len(r.signals),
        }
        snapshot = r.db.snapshot if r.db else None
        line = (
            f"{counts['vulns']} vulnerabilities, {counts['advisories']} advisories,"
            f" {counts['secrets']} secrets, {counts['signals']} signals, database snapshot {snapshot}"
        )
        return counts, line
    if step == "s4":
        bands = (*s4_prioritise.BANDS, "info")
        counts = {"scored": len(r.priorities), "kev": r.counts.get("kev", 0)}
        counts.update({f"band_{b}": r.counts.get(f"band_{b}", 0) for b in bands})
        per_band = ", ".join(f"{counts['band_' + b]} {b}" for b in bands)
        return counts, f"{len(r.priorities)} scored ({per_band}), {counts['kev']} in KEV"
    if step == "plans":
        counts = {k: r.counts.get(k, 0) for k in ("actionable", "manual", "secret", "major")}
        line = (
            f"{counts['actionable']} actionable, {counts['manual']} manual ({counts['secret']} secrets),"
            f" {counts['major']} major"
        )
        return counts, line
    if step == "s5":
        counts = {
            "opinions": len(r.opinions),
            "inspections": len(r.inspections),
            "reviews": len(r.reviews),
            "calls": r.counts.get("calls", 0),
        }
        line = (
            f"{counts['opinions']} AI opinions, {counts['inspections']} inspections,"
            f" {counts['reviews']} plan reviews, {counts['calls']} agent calls"
        )
        return counts, line
    if step == "s6":
        return {}, f"verdict {r.verdict}" if r.verdict else "; ".join(r.notes) or r.status
    return {"files": len(r.files)}, ", ".join(r.files)
