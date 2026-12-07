"""Design rule 6: only api/routes_approval.py records A1, A2 and B; nothing else writes an approval."""

import ast
from pathlib import Path

from guardian.core import workspace
from guardian.steps import gate_a
from tests.steps.gates_helpers import client, make_run, plan

GUARDIAN = workspace.ROOT / "guardian"
ROUTES = GUARDIAN / "api" / "routes_approval.py"
WRITERS = {
    "write_atomic",
    "write_json",
    "write_text",
    "write_bytes",
    "write_raw",
    "write_step",
    "open",
    "append",
}


def _mentions_approvals(node: ast.AST) -> bool:
    """True when the node names APPROVALS or the approvals.json literal anywhere inside it."""
    for n in ast.walk(node):
        if (
            isinstance(n, ast.Name | ast.Attribute)
            and (getattr(n, "id", None) or getattr(n, "attr", None)) == "APPROVALS"
        ):
            return True
        if isinstance(n, ast.Constant) and n.value == "approvals.json":
            return True
    return False


def _approval_writes(path: Path) -> list[str]:
    """Return lines in path that write approvals.json, build an Approval, or emit an approval audit event."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    hits = []
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            fn = n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")
            # The whole call: `(run.root / APPROVALS).write_text(x)` names the file in the receiver (B-059).
            if fn in WRITERS and _mentions_approvals(n):
                hits.append(f"{path.name}:{n.lineno} writes approvals.json")
            if fn == "Approval":
                hits.append(f"{path.name}:{n.lineno} builds an Approval")
        if isinstance(n, ast.Dict):
            pairs = {k.value: v for k, v in zip(n.keys, n.values, strict=True) if isinstance(k, ast.Constant)}
            v = pairs.get("event")
            if isinstance(v, ast.Constant) and v.value == "approval":
                hits.append(f"{path.name}:{n.lineno} emits an approval audit event")
    return hits


def test_only_routes_approval_writes_approvals() -> None:
    """AST scan: approvals.json writes, Approval records and approval events only in routes_approval.py."""
    outside = [h for p in sorted(GUARDIAN.rglob("*.py")) if p != ROUTES for h in _approval_writes(p)]
    assert outside == []
    inside = _approval_writes(ROUTES)
    assert any("writes approvals.json" in h for h in inside) and any(
        "approval audit event" in h for h in inside
    )


def test_the_scan_sees_a_planted_writer(tmp_path: Path) -> None:
    """A module that writes approvals.json or emits an approval event is caught by the scan."""
    bad = tmp_path / "bad.py"
    bad.write_text(
        "from guardian.steps.gate_a import APPROVALS\n"
        "def f(run, data):\n"
        "    run.root.joinpath(APPROVALS).write_text(data)\n"
        "    audit.append(p, {'event': 'approval', 'gate': 'A1'})\n",
        encoding="utf-8",
    )
    assert len(_approval_writes(bad)) == 2


def test_building_a_set_and_reading_gates_never_approve(tmp_path: Path) -> None:
    """GET /gates and a failed set build leave no approvals.json and no approval event."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    assert c.get(f"/runs/{run.id}/gates").status_code == 200
    assert c.post(f"/runs/{run.id}/sets").status_code == 409
    assert not (run.root / gate_a.APPROVALS).exists()
    assert (
        "approval" not in (run.root / "audit.jsonl").read_text(encoding="utf-8")
        if (run.root / "audit.jsonl").exists()
        else True
    )
