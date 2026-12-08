"""Gate test helpers: a run with hand-made plans, a fake relocking plugin, an HTTP client."""

import json
from pathlib import Path
from typing import Any, ClassVar

from fastapi.testclient import TestClient

from guardian.api.app import create_app
from guardian.core import config, plugins, workspace
from guardian.core.base import PackageType
from guardian.core.context import Ctx
from guardian.core.models import Edit, Plan, PlansResult, Relock
from guardian.steps import s5_plans

MANIFEST = {"name": "app", "version": "1.0.0", "dependencies": {"ms": "2.0.0", "qs": "6.0.0"}}
LOCK = '{\n  "name": "app",\n  "lockfileVersion": 3\n}\n'


class FakeRelock(PackageType):
    """A plugin whose relock rewrites package-lock.json with the manifest's dependencies (no Docker)."""

    name: ClassVar[str] = "fake"
    purl_types: ClassVar[tuple[str, ...]] = ("npm",)
    lockfiles: ClassVar[tuple[str, ...]] = ("package-lock.json",)

    def refresh_lock(self, ctx: Ctx, changed: list[str]) -> Relock:
        """Write a lockfile naming each dependency at its manifest version; record fixed flags."""
        deps = json.loads((ctx.snapshot / "package.json").read_text(encoding="utf-8"))["dependencies"]
        lock = {
            "name": "app",
            "lockfileVersion": 3,
            "packages": {f"node_modules/{k}": {"version": v} for k, v in deps.items()},
        }
        (ctx.snapshot / "package-lock.json").write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
        return Relock(status="ok", flags=["relock", "--fake"], files=["package-lock.json"])


def plan(pid: str, package: str, old: str, to: str, kind: str = "actionable", **over: Any) -> Plan:
    """An npm plan moving package from old to to through one package.json edit (manual: no edit)."""
    edits = [Edit(file="package.json", kind="json_set", path=["dependencies", package], old=old, value=to)]
    fields: dict[str, Any] = {
        "id": pid,
        "kind": kind,
        "plugin": "fake",
        "package": package,
        "from_versions": [old],
        "to_version": to,
        "targets": [f"V{pid[1:]}"],
        "edits": edits if kind == "actionable" else [],
        "reason": None if kind == "actionable" else "no published fix",
        "plan_hash": "",
    }
    p = Plan(**{**fields, **over})
    p.plan_hash = s5_plans.plan_hash(p)
    return p


def make_run(tmp: Path, plans: list[Plan]) -> workspace.Run:
    """A run folder with src/ (package.json, lockfile) and steps/plans.json holding plans."""
    run = workspace.new_run(tmp / "runs")
    src = run.root / "src"
    src.mkdir()
    (src / "package.json").write_text(json.dumps(MANIFEST, indent=2) + "\n", encoding="utf-8")
    (src / "package-lock.json").write_text(LOCK, encoding="utf-8")
    run.write_step("plans", PlansResult(status="ok", plans=plans))
    return run


def client(tmp: Path, registry: plugins.Registry | None = None) -> TestClient:
    """An HTTP client on the app serving tmp/runs with the fake relock plugin."""
    reg = registry or plugins.Registry({"fake": FakeRelock()})
    return TestClient(create_app(tmp / "runs", config.load(), reg), base_url="http://127.0.0.1/api")


def decide(
    c: TestClient, run: workspace.Run, p: Plan, decision: str = "approve", name: str = "Reviewer"
) -> Any:
    """POST an A1 decision on plan p with its current hash."""
    body = {"plan_hash": p.plan_hash, "decision": decision, "name": name}
    return c.post(f"/runs/{run.id}/plans/{p.id}/decision", json=body)
