"""Gate A support: plan conflicts, standing decisions and the A2 set (edits, one relock, diff, set_hash).

Reads approvals.json; never writes it. Only api/routes_approval.py records a decision (design rule 6).
"""

import difflib
import hashlib
import json
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from guardian.core import evidence, pipeline, workspace
from guardian.core.context import Ctx
from guardian.core.models import Approval, Approvals, Plan, PlanSet, PlansResult, Relock, SetPlan
from guardian.core.plugins import Registry
from guardian.core.workspace import Run

APPROVALS = "approvals.json"
SETS = "sets"


class GateError(ValueError):
    """A gate precondition that does not hold (no approved plans, unknown set)."""


def read_approvals(run: Run) -> Approvals:
    """Return approvals.json, or no decisions when the file does not exist yet."""
    path = run.root / APPROVALS
    if not path.is_file():
        return Approvals()
    return Approvals.model_validate_json(path.read_text(encoding="utf-8"))


def standing(approvals: Approvals) -> dict[tuple[str, str], Approval]:
    """Return the latest decision per (gate, target); later decisions replace earlier ones."""
    out: dict[tuple[str, str], Approval] = {}
    for a in approvals.decisions:
        out[(a.gate, a.target)] = a
    return out


def approved_plans(plans: Iterable[Plan], approvals: Approvals) -> list[Plan]:
    """Return actionable plans whose standing A1 decision is approve on their current plan_hash."""
    now = standing(approvals)
    out = []
    for p in plans:
        a = now.get(("A1", p.id))
        if p.kind == "actionable" and a is not None and a.decision == "approve" and a.hash == p.plan_hash:
            out.append(p)
    return out


def conflicts(plans: Iterable[Plan]) -> list[list[str]]:
    """Return plan id pairs that change one package: same plugin and name, or one key set two ways (D16)."""
    actionable = [p for p in plans if p.kind == "actionable"]
    out = []
    for i, a in enumerate(actionable):
        keys_a = {(e.file, tuple(e.path), e.line): e.value for e in a.edits}
        for b in actionable[i + 1 :]:
            same_pkg = (a.plugin, a.package) == (b.plugin, b.package)
            clash = any(keys_a.get((e.file, tuple(e.path), e.line), e.value) != e.value for e in b.edits)
            if same_pkg or clash:
                out.append([a.id, b.id])
    return out


def set_hash(s: PlanSet) -> str:
    """Return the SHA-256 over plan ids and hashes, the combined patch, every file and the relock flags."""
    body = {
        "plans": [[p.id, p.plan_hash] for p in s.plans],
        "patch": s.patch_sha256,
        "files": s.files,
        "flags": [r.flags for r in s.relock],
    }
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode("utf-8")).hexdigest()


def set_dir(run: Run, set_id: str) -> Path:
    """Return raw/sets/<id>/ (write-once set record, patch and files)."""
    return run.raw_path(f"{SETS}/{set_id}")


def read_set(run: Run, set_id: str) -> PlanSet:
    """Return raw/sets/<id>/set.json; GateError when the set does not exist."""
    path = set_dir(run, set_id) / "set.json"
    if not path.is_file():
        raise GateError(f"no set {set_id}")
    return PlanSet.model_validate_json(path.read_text(encoding="utf-8"))


def stored_hash(run: Run, s: PlanSet) -> str:
    """Recompute set_hash from the stored patch and files, so an edited file on disk changes it."""
    root = set_dir(run, s.id)
    patch = evidence.sha256(root / "patch.diff")
    files = {rel: evidence.sha256(root / "files" / rel) for rel in s.files}
    return set_hash(s.model_copy(update={"patch_sha256": patch, "files": files}))


def _next_id(run: Run) -> str:
    """Return the next free set id A0001, A0002, ..."""
    root = run.raw_path(SETS)
    used = [int(p.name[1:]) for p in root.glob("A[0-9][0-9][0-9][0-9]")] if root.is_dir() else []
    return f"A{max(used, default=0) + 1:04d}"


def _copy_src(src: Path, dest: Path) -> None:
    """Copy the snapshot without .git into a fresh throwaway folder."""
    workspace.remove_tree(dest)
    shutil.copytree(src, dest, ignore=shutil.ignore_patterns(".git"))


def _diff(src: Path, work: Path, rels: list[str]) -> str:
    """Return one unified diff of every changed file, a/ and b/ prefixed like git."""
    out: list[str] = []
    for rel in rels:
        old = (
            (src / rel).read_text(encoding="utf-8").splitlines(keepends=True) if (src / rel).is_file() else []
        )
        new = (work / rel).read_text(encoding="utf-8").splitlines(keepends=True)
        out += difflib.unified_diff(old, new, f"a/{rel}", f"b/{rel}")
    return "".join(out)


def build_set(run: Run, cfg: dict[str, Any], registry: Registry) -> PlanSet:
    """Build the next set from A1-approved plans: apply edits, relock once per plugin, store files, diff."""
    plans = run.read_step("plans", PlansResult).plans
    chosen = approved_plans(plans, read_approvals(run))
    if not chosen:
        raise GateError("no plan is approved at A1")
    if clash := conflicts(chosen):
        raise GateError(f"approved plans conflict: {clash}")
    set_id = _next_id(run)
    src, work = run.root / "src", run.root / "work" / SETS / set_id
    _copy_src(src, work)
    ctx = Ctx(run, cfg, evidence.Store(run.root / "evidence.jsonl"), work)
    s = PlanSet(
        id=set_id,
        plans=[SetPlan(id=p.id, plan_hash=p.plan_hash) for p in chosen],
        status="prepared",
        created=datetime.now(UTC),
        patch=f"raw/{SETS}/{set_id}/patch.diff",
        patch_sha256="",
        set_hash="",
    )
    changed: list[str] = []
    by_plugin: dict[str, list[Plan]] = {}
    for p in chosen:
        by_plugin.setdefault(p.plugin or "", []).append(p)
    for name, group in sorted(by_plugin.items()):
        plugin = registry.plugins.get(name)
        if plugin is None:
            s.status = "edit_failed"
            s.notes.append(f"plugin {name} not loaded: its plans cannot apply")
            continue
        files, err = pipeline.safe(
            name, "apply", plugin.apply, work, [e for p in group for e in p.edits], default=None
        )
        if files is None:
            s.status = "edit_failed"
            s.notes.append(f"{name} apply failed: {err.error if err else 'no result'}")
            continue
        changed += [f for f in files if f not in changed]
        relock, err = pipeline.safe(name, "refresh_lock", plugin.refresh_lock, ctx, files, default=None)
        relock = relock or Relock(status="failed", note=err.error if err else "no relock result")
        s.relock.append(relock)
        changed += [f for f in relock.files if f not in changed]
        if relock.status != "ok" and s.status == "prepared":
            s.status = "lockfile_not_prepared" if relock.status == "not_run" else "relock_failed"
        s.notes += [f"{name} relock {relock.status}: {relock.note}"] if relock.note else []
        s.notes += relock.findings
    root = set_dir(run, set_id)
    patch = _diff(src, work, sorted(changed))
    run.write_raw(f"{SETS}/{set_id}/patch.diff", patch.encode("utf-8"))
    for rel in sorted(changed):
        run.write_raw(f"{SETS}/{set_id}/files/{rel}", (work / rel).read_bytes())
        s.files[rel] = evidence.sha256(root / "files" / rel)
    s.patch_sha256 = evidence.sha256(root / "patch.diff")
    s.set_hash = set_hash(s)
    run.write_raw(f"{SETS}/{set_id}/set.json", s.model_dump_json(indent=2).encode("utf-8"))
    return s
