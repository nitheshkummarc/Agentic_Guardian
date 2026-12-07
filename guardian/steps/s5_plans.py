"""s5 plans: one plan per vulnerable package, manual plans for what v1 cannot edit and for secrets.

Writes steps/plans.json. Code only, no agent output (R8); plan_hash covers intent, never a lockfile (Task 4).
"""

import hashlib
import json
from collections import Counter
from collections.abc import Callable, Sequence
from typing import Any

from guardian.core import evidence, identity, pipeline
from guardian.core.base import PackageType
from guardian.core.context import Ctx
from guardian.core.models import Plan, PlansResult, S2Result, S3Result, Secret, Vuln
from guardian.core.plugins import Registry
from guardian.core.workspace import Run

VersionKey = Callable[[str], tuple[tuple[int, int | str], ...]]
ROTATE_REASON = "secret: revoke and rotate it at the issuer, then delete it from the file; history is kept"
ROTATE_HISTORY_REASON = "secret in history only: revoke and rotate it at the issuer; history is kept"
NO_FIX = "no published fix"
NO_SINGLE_FIX = "no single version fixes every advisory with a published fix"


def plan_hash(plan: Plan) -> str:
    """Return the SHA-256 of the plan's intent: kind, package, from and to versions, targets and edits."""
    intent = {
        "kind": plan.kind,
        "plugin": plan.plugin,
        "package": plan.package,
        "from": plan.from_versions,
        "to": plan.to_version,
        "targets": plan.targets,
        "edits": [e.model_dump() for e in plan.edits],
    }
    return hashlib.sha256(json.dumps(intent, sort_keys=True).encode("utf-8")).hexdigest()


def fixes(candidate: str, fixed_in: Sequence[str], key: VersionKey) -> bool:
    """True when candidate is past a fix and no later fix shares its major (fixed_in only, no ranges)."""
    c = key(candidate)
    if not any(key(f) <= c for f in fixed_in):
        return False
    return not any(key(f) > c and key(f)[:1] == c[:1] for f in fixed_in)


def lowest_fix(installed: Sequence[str], fixed_ins: Sequence[Sequence[str]], key: VersionKey) -> str | None:
    """Return the lowest published fix, never below an installed version, that fixes every advisory."""
    floor = max((key(v) for v in installed), default=())
    candidates = sorted({f for fs in fixed_ins for f in fs if key(f) >= floor}, key=key)
    return next((c for c in candidates if all(fixes(c, fs, key) for fs in fixed_ins)), None)


def _plugin_for(registry: Registry, purl_type: str) -> PackageType | None:
    """Return the plugin declaring this purl type, or None."""
    return next((p for p in registry.plugins.values() if purl_type in p.purl_types), None)


def _package_plan(
    ctx: Ctx, registry: Registry, name: str, purl_type: str, vulns: list[Vuln], res: PlansResult
) -> Plan:
    """Build one package's plan from its vulnerabilities; the plugin's plan_fix supplies the edits."""
    plugin = _plugin_for(registry, purl_type)
    key: VersionKey = plugin.version_key if plugin else identity.generic_version_key
    versions = sorted({identity.parse_purl(v.purl).version or "" for v in vulns} - {""}, key=key)
    fixable = [v for v in vulns if v.fixed_in]
    plan = Plan(
        id="",
        kind="manual",
        plugin=plugin.name if plugin else None,
        package=name,
        purl_type=purl_type,
        from_versions=versions,
        targets=sorted({v.id for v in vulns}),
        unfixed=sorted({v.advisory for v in vulns if not v.fixed_in}),
        plan_hash="",
    )
    if not fixable:
        plan.reason = NO_FIX
        return plan
    to = lowest_fix(versions, [v.fixed_in for v in fixable], key)
    if to is None:
        plan.reason = NO_SINGLE_FIX
        return plan
    plan.to_version = to
    plan.fixes = sorted({v.advisory for v in fixable})
    plan.major = any(key(v)[:1] != key(to)[:1] for v in versions)
    if plugin is None:
        plan.reason = f"no plugin for {purl_type} packages: no edits in v1"
        return plan
    fix, err = pipeline.safe(plugin.name, "plan_fix", plugin.plan_fix, ctx, name, versions, to, default=None)
    if err is not None:
        res.plugin_errors.append(err)
    if fix is None:
        plan.reason = f"plan_fix failed: {err.error if err else 'no result'}"
        return plan
    plan.notes = fix.notes
    if fix.manual is not None or not fix.edits:
        plan.reason = fix.manual or "plan_fix returned no edits"
        return plan
    plan.kind, plan.edits = "actionable", fix.edits
    return plan


def _secret_plan(s: Secret) -> Plan:
    """Return the manual plan for one committed secret: never fixed automatically (design rule 8)."""
    where = f"{s.file}:{s.line}" if s.line else s.file
    return Plan(
        id="",
        kind="manual",
        targets=[s.id],
        reason=ROTATE_REASON if s.at_head else ROTATE_HISTORY_REASON,
        notes=[f"{s.rule} in {where}" + ("" if s.at_head else " (history only)")],
        plan_hash="",
    )


def build(ctx: Ctx, registry: Registry, s2: S2Result, s3: S3Result, res: PlansResult) -> list[Plan]:
    """Group vulnerabilities by package (purl type and name) and add one manual plan per secret."""
    names = {identity.canonical(c.purl): c.name for c in s2.components}
    groups: dict[tuple[str, str], list[Vuln]] = {}
    for v in s3.vulns:
        p = identity.parse_purl(v.purl)
        name = names.get(identity.canonical(v.purl)) or "/".join(x for x in (p.namespace, p.name) if x)
        groups.setdefault((p.type, name), []).append(v)
    plans = [_package_plan(ctx, registry, n, t, vs, res) for (t, n), vs in sorted(groups.items())]
    plans += [_secret_plan(s) for s in s3.secrets]
    for i, plan in enumerate(plans, 1):
        plan.id = f"P{i:04d}"
        plan.plan_hash = plan_hash(plan)
    return plans


def plans(run: Run, cfg: dict[str, Any], registry: Registry) -> PlansResult:
    """Write steps/plans.json from s2 and s3; not_run when s3 found nothing to plan from."""
    res = PlansResult(status="not_run")
    s3 = run.read_step("s3", S3Result)
    if s3.status in ("not_run", "failed"):
        res.notes.append(f"s3 status {s3.status}: nothing to plan")
    else:
        s2 = run.read_step("s2", S2Result)
        ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), run.root / "src")
        res.plans = build(ctx, registry, s2, s3, res)
        res.status = "ok" if s3.status == "ok" and not res.plugin_errors else "inconclusive"
        if s3.status != "ok":
            res.notes.append(f"s3 status {s3.status}: plans cover only what s3 found")
    res.counts = dict(sorted(Counter(p.kind for p in res.plans).items()))
    res.counts["major"] = sum(p.major for p in res.plans)
    res.counts["secret"] = sum(p.package is None for p in res.plans)
    run.write_step("plans", res)
    pipeline.record_status(run, "plans", res.status)
    return res
