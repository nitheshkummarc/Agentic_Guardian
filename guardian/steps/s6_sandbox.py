"""s6 sandbox: apply the A2-approved set as is, install, build, test, rescan on s3's snapshot; code verdict.

Writes steps/s6.json. Never regenerates the lockfile (D38); a missing snapshot is not_run, no other (D20).
"""

import json
import shutil
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from guardian.core import dbcache, evidence, identity, pipeline, sandbox, scanners, workspace
from guardian.core.base import SandboxPlan
from guardian.core.context import Ctx
from guardian.core.models import (
    Plan,
    PlanSet,
    PlansResult,
    S3Result,
    S6Check,
    S6Result,
    StepStatus,
    Verdict,
    Vuln,
)
from guardian.core.plugins import Registry
from guardian.core.workspace import Run
from guardian.steps import gate_a, s3_risks
from guardian.steps.s3_risks import Record


def verdict(checks: Iterable[S6Check]) -> Verdict:
    """FAILED if any check fails; PARTIAL if any is not_run or warn, or there are none; else VERIFIED."""
    states = [c.status for c in checks]
    if "fail" in states:
        return "FAILED"
    if not states or "not_run" in states or "warn" in states:
        return "PARTIAL"
    return "VERIFIED"


@dataclass
class Comparison:
    """Before and after advisories: fixed only when a tool that reported it before ran after (D21)."""

    fixed: list[str] = field(default_factory=list)
    remaining: list[str] = field(default_factory=list)
    unconfirmed: list[str] = field(default_factory=list)
    new: list[str] = field(default_factory=list)


def _package(purl: str) -> tuple[str, str | None, str]:
    """Return (type, namespace, normalised name): the package without its version."""
    p = identity.parse_purl(purl)
    return p.type, p.namespace, identity.generic_norm_name(p.name)


def compare(before: list[Vuln], after: list[Record], ran_after: set[str]) -> Comparison:
    """Match s3 vulnerabilities to rescan records by package and any shared advisory id."""
    out = Comparison()
    matched: set[int] = set()
    for v in before:
        ids = {v.advisory, *v.aliases}
        hits = [i for i, r in enumerate(after) if _package(r.purl) == _package(v.purl) and r.ids & ids]
        matched.update(hits)
        if hits:
            out.remaining.append(v.id)
        elif set(v.found_by) & ran_after:
            out.fixed.append(v.id)
        else:
            out.unconfirmed.append(v.id)
    out.new = sorted({f"{r.purl} {min(r.ids)}" for i, r in enumerate(after) if i not in matched})
    return out


def _refuse(run: Run, res: S6Result, why: str) -> S6Result:
    """Write s6 as not_run with the reason; nothing was installed or scanned."""
    res.status, res.verdict = "not_run", None
    res.notes.append(why)
    return _finish(run, res)


def _finish(run: Run, res: S6Result) -> S6Result:
    """Write steps/s6.json and record the status; the verdict leads the notes the report shows."""
    if res.verdict is not None:
        failed = [f"{c.name} {c.status}" for c in res.checks if c.status != "pass"]
        res.notes.insert(0, f"verdict {res.verdict}" + (f": {', '.join(failed)}" if failed else ""))
    run.write_step("s6", res)
    pipeline.record_status(run, "s6", res.status)
    return res


def _approved(run: Run, s: PlanSet) -> str | None:
    """Return why the set may not run; None when A2 approved this set_hash and the files still match it."""
    a = gate_a.standing(gate_a.read_approvals(run)).get(("A2", s.id))
    if a is None or a.decision != "approve":
        return f"set {s.id} is not approved at A2"
    if a.hash != s.set_hash or gate_a.stored_hash(run, s) != s.set_hash:
        return f"set {s.id} changed since A2: set_hash differs"
    return None


def apply_set(run: Run, s: PlanSet, dest: Path) -> S6Check:
    """Fresh copy of the snapshot plus the set's stored files byte for byte; fail when any copy differs."""
    if dest.exists():
        workspace.remove_tree(dest)
    shutil.copytree(run.root / "src", dest, ignore=shutil.ignore_patterns(".git"))
    root = gate_a.set_dir(run, s.id) / "files"
    for rel in s.files:
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, dest / rel)
    bad = [rel for rel, digest in s.files.items() if evidence.sha256(dest / rel) != digest]
    if bad:
        return S6Check(name="apply", status="fail", detail=f"files differ from the A2 set: {', '.join(bad)}")
    return S6Check(name="apply", status="pass", detail=f"{len(s.files)} files from set {s.id}")


def run_plan(
    run: Run,
    cfg: dict[str, Any],
    plan: SandboxPlan,
    work: Path,
    tag: str,
    expected: dict[str, str],
    box: sandbox.Boxer,
) -> list[S6Check]:
    """Install (network on, scripts off), optional build, tests (network off); logs in raw/sandbox/."""
    where = f" ({plan.workdir})" if plan.workdir else ""
    checks: list[S6Check] = []
    steps = [("install", plan.install, True), ("build", plan.build, False), ("test", plan.test, False)]
    for name, argv, network in steps:
        if argv is None:
            if name == "test":
                checks.append(
                    S6Check(name="test", status="not_run", detail=(plan.no_test or "no test command") + where)
                )
            continue
        if checks and checks[0].status in ("fail", "not_run"):
            checks.append(S6Check(name=name, status="not_run", detail=f"install {checks[0].status}{where}"))
            continue
        r = box(sandbox.Box(plan.image, argv, network, plan.workdir, plan.env), work, cfg["sandbox"])
        log = f"sandbox/{tag}-{name}.log"
        if r.ran:
            run.write_raw(log, r.log.encode("utf-8", errors="replace"))
        c = S6Check(name=name, status=r.status, detail=r.note + where, log=f"raw/{log}" if r.ran else None)
        if name == "install" and c.status == "pass":
            # D38: the lockfile installed is the approved one byte for byte.
            changed = [rel for rel, d in expected.items() if evidence.sha256(work / rel) != d]
            if changed:
                c = c.model_copy(update={"status": "fail", "detail": f"install changed {', '.join(changed)}"})
            elif plan.warn:
                c = c.model_copy(update={"status": "warn", "detail": plan.warn + where})
        checks.append(c)
    return checks


def install_and_test(
    run: Run,
    cfg: dict[str, Any],
    registry: Registry,
    names: list[str],
    work: Path,
    tag: str,
    expected: dict[str, str],
    box: sandbox.Boxer,
) -> tuple[list[S6Check], list[str]]:
    """Each plugin's sandbox plans on work: install, build, tests; not_run when a plugin has none."""
    ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), work)
    checks: list[S6Check] = []
    notes: list[str] = []
    for name in names:
        plugin = registry.plugins.get(name)
        none: list[SandboxPlan] = []
        tps, err = (
            pipeline.safe(name, "test_plan", plugin.test_plan, ctx, default=none) if plugin else (none, None)
        )
        notes += [f"{name} test_plan failed: {err.error}"] if err else []
        if not tps:
            why = f"{name}: no sandbox test plan"
            checks += [S6Check(name=n, status="not_run", detail=why) for n in ("install", "test")]
        for i, tp in enumerate(tps, 1):
            checks += run_plan(run, cfg, tp, work, f"{tag}-{name}{i}", expected, box)
    return checks, notes


def retry_each(
    run: Run, cfg: dict[str, Any], registry: Registry, plans: list[Plan], tag: str, box: sandbox.Boxer
) -> dict[str, Verdict]:
    """After FAILED: each plan alone with its own relocked lockfile (never shipped, no approval)."""
    out: dict[str, Verdict] = {}
    for p in plans:
        name = p.plugin or ""
        plugin = registry.plugins.get(name)
        if plugin is None:
            out[p.id] = "FAILED"
            continue
        work = run.root / "work" / "s6" / tag / f"retry-{p.id}"
        workspace.remove_tree(work)
        shutil.copytree(run.root / "src", work, ignore=shutil.ignore_patterns(".git"))
        ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), work)
        files, _ = pipeline.safe(name, "apply", plugin.apply, work, p.edits, default=None)
        if files is None:
            out[p.id] = "FAILED"
            continue
        relock, _ = pipeline.safe(name, "refresh_lock", plugin.refresh_lock, ctx, files, default=None)
        if relock is None or relock.status != "ok":
            out[p.id] = "PARTIAL" if relock is not None and relock.status == "not_run" else "FAILED"
            continue
        expected = {rel: evidence.sha256(work / rel) for rel in [*files, *relock.files]}
        checks, _ = install_and_test(run, cfg, registry, [name], work, f"{tag}-retry-{p.id}", expected, box)
        # A retry finds what breaks install or tests; it never rescans, so it is never VERIFIED.
        checks.append(S6Check(name="rescan", status="not_run", detail="retries do not rescan"))
        out[p.id] = verdict(checks)
    return out


def rescan(
    run: Run, cfg: dict[str, Any], s3: S3Result, scan_dir: Path, tag: str
) -> tuple[S6Check, list[Record], set[str]]:
    """Scan the applied copy with Syft, Grype and OSV-Scanner on s3's recorded snapshot only."""
    # Scanners run from an empty working dir (core/proc.py): a relative path would point nowhere.
    scan_dir = scan_dir.resolve()
    if s3.db is None:
        return S6Check(name="rescan", status="not_run", detail="s3 recorded no database snapshot"), [], set()
    snap = dbcache.verify(s3.db, workspace.ROOT / cfg["scanners"]["db_cache"])
    if snap is None:
        why = f"snapshot {s3.db.snapshot} missing or changed; no other snapshot is used"
        return S6Check(name="rescan", status="not_run", detail=why), [], set()
    sbom, cdx = run.raw_path(f"rescan/{tag}/syft.json"), run.raw_path(f"rescan/{tag}/sbom.cdx.json")
    sbom.parent.mkdir(parents=True, exist_ok=True)
    records: list[Record] = []
    ran: set[str] = set()
    if scanners.syft(scan_dir, sbom, cdx).exit_code == 0:
        g = scanners.grype(sbom, snap)
        if g.exit_code == 0:
            run.write_raw(f"rescan/{tag}/grype.json", g.stdout)
            records += s3_risks.grype_records(json.loads(g.stdout))[0]
            ran.add(s3_risks.GRYPE)
    o = scanners.osv(scan_dir, dbcache.osv_dir(snap))
    if o.exit_code in (0, 1) and o.stdout:
        run.write_raw(f"rescan/{tag}/osv.json", o.stdout)
        records += s3_risks.osv_records(json.loads(o.stdout), scan_dir)[0]
        ran.add(s3_risks.OSV)
    if not ran:
        return S6Check(name="rescan", status="not_run", detail="no scanner ran on the applied copy"), [], ran
    return (
        S6Check(name="rescan", status="pass", detail=f"snapshot {snap.name}: {', '.join(sorted(ran))}"),
        records,
        ran,
    )


def _rescan_check(base: S6Check, cmp: Comparison, targeted: set[str]) -> S6Check:
    """Fail when a targeted advisory remains; warn when one is unconfirmed or a new advisory appears."""
    if base.status != "pass":
        return base
    left = sorted(targeted & set(cmp.remaining))
    if left:
        return S6Check(name="rescan", status="fail", detail=f"still reported: {', '.join(left)}")
    unsure = sorted(targeted & set(cmp.unconfirmed))
    if unsure or cmp.new:
        detail = "; ".join(
            x
            for x in (
                f"unconfirmed: {', '.join(unsure)}" if unsure else "",
                f"new: {len(cmp.new)}" if cmp.new else "",
            )
            if x
        )
        return S6Check(name="rescan", status="warn", detail=detail)
    return base


def _attempt(run: Run, set_id: str) -> str:
    """Return the first <set>-<n> no work copy, rescan folder or log uses (raw/ is write-once, B-064)."""
    logs = run.raw_path("sandbox")
    n = 1
    while (
        (run.root / "work" / "s6" / f"{set_id}-{n}").exists()
        or run.raw_path(f"rescan/{set_id}-{n}").exists()
        or (logs.is_dir() and any(logs.glob(f"{set_id}-{n}-*")))
    ):
        n += 1
    return f"{set_id}-{n}"


def validate(
    run: Run, cfg: dict[str, Any], registry: Registry, set_id: str, box: sandbox.Boxer = sandbox.run_box
) -> S6Result:
    """Run s6 for one set: refuse unless A2 approved its exact hash; otherwise checks, comparison, verdict."""
    res = S6Result(status="ok", set=set_id)
    try:
        s = gate_a.read_set(run, set_id)
    except gate_a.GateError as e:
        return _refuse(run, res, str(e))
    res.set_hash = s.set_hash
    if why := _approved(run, s):
        return _refuse(run, res, why)
    res.checks.append(S6Check(name="set_hash", status="pass", detail=s.set_hash))
    tag = _attempt(run, set_id)
    work = run.root / "work" / "s6" / tag
    res.checks.append(apply_set(run, s, work / "install"))
    plans = {p.id: p for p in run.read_step("plans", PlansResult).plans}
    chosen = [plans[p.id] for p in s.plans if p.id in plans]
    if res.checks[-1].status == "pass":
        names = sorted({p.plugin or "" for p in chosen})
        checks, notes = install_and_test(run, cfg, registry, names, work / "install", tag, s.files, box)
        res.checks += checks
        res.notes += notes
        apply_set(run, s, work / "scan")
        s3 = run.read_step("s3", S3Result)
        base, records, ran = rescan(run, cfg, s3, work / "scan", tag)
        cmp = compare(s3.vulns, records, ran)
        targeted = {v for p in chosen for v in p.targets}
        res.checks.append(_rescan_check(base, cmp, targeted))
        res.fixed, res.remaining, res.unconfirmed, res.new = (
            cmp.fixed,
            cmp.remaining,
            cmp.unconfirmed,
            cmp.new,
        )
        res.snapshot = s3.db.snapshot if s3.db else None
    res.verdict = verdict(res.checks)
    if res.verdict == "FAILED" and len(chosen) > 1:
        res.retries = retry_each(run, cfg, registry, chosen, tag, box)
    status: StepStatus = (
        "ok" if res.verdict == "VERIFIED" else "inconclusive" if res.verdict == "PARTIAL" else "failed"
    )
    res.status = status
    return _finish(run, res)


def not_run(run: Run, why: str) -> S6Result:
    """Record s6 as not_run with the reason (no approved set, Docker missing)."""
    return _finish(run, S6Result(status="not_run", notes=[why]))
