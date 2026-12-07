"""Manual plans (Task 4): acknowledged only, never approved, never in a set."""

from pathlib import Path

from guardian.steps import gate_a
from tests.steps.gates_helpers import client, decide, make_run, plan


def test_manual_plan_can_be_acknowledged_with_a_name(tmp_path: Path) -> None:
    """acknowledge on a manual plan is recorded with its plan_hash and the name."""
    m = plan("P0001", "lodahs", "1.0.0", "1.0.0", kind="manual")
    run = make_run(tmp_path, [m])
    r = decide(client(tmp_path), run, m, "acknowledge", "Ada")
    assert r.status_code == 200 and r.json()["decision"] == "acknowledge" and r.json()["by"] == "Ada"


def test_manual_plan_cannot_be_approved_rejected_or_deferred(tmp_path: Path) -> None:
    """approve, reject and defer on a manual plan are 409 and record nothing."""
    m = plan("P0001", "lodahs", "1.0.0", "1.0.0", kind="manual")
    run = make_run(tmp_path, [m])
    c = client(tmp_path)
    for d in ("approve", "reject", "defer"):
        r = decide(c, run, m, d)
        assert r.status_code == 409 and r.json()["detail"] == "manual plans can only be acknowledged", d
    assert not (run.root / "approvals.json").exists()


def test_acknowledge_is_only_for_manual_plans(tmp_path: Path) -> None:
    """An actionable plan cannot be merely acknowledged (422): it is approved, rejected or deferred."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    assert decide(client(tmp_path), run, p, "acknowledge").status_code == 422


def test_manual_plans_never_enter_a_set(tmp_path: Path) -> None:
    """An acknowledged manual plan beside an approved one: the set holds only the approved plan."""
    p, m = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "lodahs", "1.0.0", "1.0.0", kind="manual")
    run = make_run(tmp_path, [p, m])
    c = client(tmp_path)
    decide(c, run, p)
    decide(c, run, m, "acknowledge")
    s = c.post(f"/runs/{run.id}/sets").json()
    assert [x["id"] for x in s["plans"]] == ["P0001"]
    assert [x.id for x in gate_a.approved_plans([p, m], gate_a.read_approvals(run))] == ["P0001"]


def test_a_manual_plan_alone_builds_no_set(tmp_path: Path) -> None:
    """Only an acknowledged manual plan: no set can be built (409)."""
    m = plan("P0001", "lodahs", "1.0.0", "1.0.0", kind="manual")
    run = make_run(tmp_path, [m])
    c = client(tmp_path)
    decide(c, run, m, "acknowledge")
    assert c.post(f"/runs/{run.id}/sets").status_code == 409
