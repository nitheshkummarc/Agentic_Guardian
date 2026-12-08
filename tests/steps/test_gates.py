"""Gates A1 and A2 through HTTP: hashes, names, audit events, the set and its diff, refusals."""

import json
from pathlib import Path
from typing import Any

import pytest

from guardian.core import audit, plugins, sandbox
from guardian.core.models import Approvals, PlanSet, PlansResult
from guardian.steps import gate_a
from tests.packages.npm.test_npm import REAL
from tests.steps.gates_helpers import FakeRelock, client, decide, make_run, plan


def approvals(run: Any) -> list[dict[str, Any]]:
    """Return approvals.json decisions as dicts ([] when absent)."""
    path = run.root / "approvals.json"
    return json.loads(path.read_text(encoding="utf-8"))["decisions"] if path.is_file() else []


def audit_events(run: Any) -> list[dict[str, Any]]:
    """Return the approval events in audit.jsonl."""
    path = run.root / "audit.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
    return [e for e in (json.loads(x)["event"] for x in lines) if e.get("event") == "approval"]


# A1


def test_a1_records_a_named_decision_by_plan_hash_with_an_audit_event(tmp_path: Path) -> None:
    """Approving with the current plan_hash and a name writes approvals.json and one chained audit event."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    r = decide(client(tmp_path), run, p, name="  Ada  ")
    assert r.status_code == 200, r.text
    [a] = approvals(run)
    assert (a["gate"], a["target"], a["hash"], a["decision"], a["by"]) == (
        "A1",
        "P0001",
        p.plan_hash,
        "approve",
        "Ada",
    )
    [e] = audit_events(run)
    assert (e["gate"], e["target"], e["hash"], e["by"]) == ("A1", "P0001", p.plan_hash, "Ada")
    assert audit.verify(run.root / "audit.jsonl") is None


def test_a1_refuses_a_changed_plan_and_records_nothing(tmp_path: Path) -> None:
    """A plan_hash that differs from the stored plan's is 409; no decision and no audit event."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    stale = p.model_copy(update={"plan_hash": "0" * 64})
    r = decide(client(tmp_path), run, stale)
    assert r.status_code == 409 and "plan_hash" in r.json()["detail"]
    assert approvals(run) == [] and audit_events(run) == []


def test_a1_needs_a_name(tmp_path: Path) -> None:
    """A blank or missing name is refused (422); unknown fields are refused too."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    assert decide(c, run, p, name="   ").status_code == 422
    url = f"/runs/{run.id}/plans/P0001/decision"
    assert c.post(url, json={"plan_hash": p.plan_hash, "decision": "approve"}).status_code == 422
    body = {"plan_hash": p.plan_hash, "decision": "approve", "name": "A", "force": True}
    assert c.post(url, json=body).status_code == 422
    assert approvals(run) == []


def test_unknown_or_malformed_ids_are_404(tmp_path: Path) -> None:
    """A run id that is not a run id (traversal included), an unknown plan or set: 404, nothing written."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    body = {"plan_hash": p.plan_hash, "decision": "approve", "name": "A"}
    for url in (
        "/runs/..%2F..%2Fx/plans/P0001/decision",
        "/runs/20991231T000000Z-ffff/plans/P0001/decision",
        f"/runs/{run.id}/plans/P0009/decision",
    ):
        assert c.post(url, json=body).status_code == 404, url
    assert c.get(f"/runs/{run.id}/sets/A0001").status_code == 404
    for sid in ("..%2Fplans", "%2E%2E", "%2E%2E%2F%2E%2E%2Fsteps"):
        assert c.get(f"/runs/{run.id}/sets/{sid}").status_code == 404, sid
    # Folders with steps/ whose names are not run ids are never served: one inside runs/, one above it.
    for folder in (tmp_path / "runs" / "notarun", tmp_path):
        (folder / "steps").mkdir(parents=True, exist_ok=True)
        (folder / "steps" / "plans.json").write_text(PlansResult(status="ok").model_dump_json())
    for rid in ("notarun", "%2E%2E"):
        assert c.get(f"/runs/{rid}/gates").status_code == 404, rid
    assert approvals(run) == []


def test_latest_decision_stands(tmp_path: Path) -> None:
    """Approve then reject: the plan is no longer approved, and no set can be built from it."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    assert decide(c, run, p).status_code == 200
    assert decide(c, run, p, "reject").status_code == 200
    assert gate_a.approved_plans([p], gate_a.read_approvals(run)) == []
    r = c.post(f"/runs/{run.id}/sets")
    assert r.status_code == 409 and r.json()["detail"] == "no plan is approved at A1"


def test_only_local_hosts_and_json_bodies_are_served(tmp_path: Path) -> None:
    """A foreign Host header (DNS rebinding) is 400; a form or text body never records a decision."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    url = f"/runs/{run.id}/plans/P0001/decision"
    body = json.dumps({"plan_hash": p.plan_hash, "decision": "approve", "name": "A"})
    for host in ("evil.example", "testserver"):
        assert c.post(url, content=body, headers={"Host": host}).status_code == 400, host
    assert c.post(url, content=body, headers={"Content-Type": "text/plain"}).status_code == 422
    assert approvals(run) == []


# A2


def test_a2_set_holds_the_approved_edits_one_relock_diff_and_hash(tmp_path: Path) -> None:
    """The set applies approved edits, relocks once, stores files and a diff with the lockfile, hashes it."""
    p1, p2 = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "qs", "6.0.0", "6.0.4")
    run = make_run(tmp_path, [p1, p2])
    c = client(tmp_path)
    assert decide(c, run, p1).status_code == decide(c, run, p2).status_code == 200
    r = c.post(f"/runs/{run.id}/sets")
    assert r.status_code == 200, r.text
    s = r.json()
    assert (s["id"], s["status"], [p["id"] for p in s["plans"]]) == ("A0001", "prepared", ["P0001", "P0002"])
    assert sorted(s["files"]) == ["package-lock.json", "package.json"]
    assert '-    "ms": "2.0.0",' in s["diff"] and '+    "ms": "2.1.3",' in s["diff"]
    assert '+    "node_modules/qs": {' in s["diff"] and "b/package-lock.json" in s["diff"]
    stored = gate_a.read_set(run, "A0001")
    assert s["set_hash"] == stored.set_hash == gate_a.set_hash(stored) == gate_a.stored_hash(run, stored)
    assert [r.flags for r in stored.relock] == [["relock", "--fake"]]
    # The analysed copy is never edited.
    assert json.loads((run.root / "src" / "package.json").read_text())["dependencies"]["ms"] == "2.0.0"


def test_a2_records_a_named_decision_by_set_hash(tmp_path: Path) -> None:
    """Approving the set with its set_hash and a name is recorded with an audit event; a wrong hash is 409."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    url = f"/runs/{run.id}/sets/A0001/decision"
    assert c.post(url, json={"set_hash": "f" * 64, "decision": "approve", "name": "Ada"}).status_code == 409
    assert c.post(url, json={"set_hash": s["set_hash"], "decision": "approve", "name": ""}).status_code == 422
    r = c.post(url, json={"set_hash": s["set_hash"], "decision": "approve", "name": "Ada"})
    assert r.status_code == 200, r.text
    assert [(a["gate"], a["target"], a["hash"]) for a in approvals(run)][-1] == ("A2", "A0001", s["set_hash"])
    assert [e["gate"] for e in audit_events(run)] == ["A1", "A2"]


def test_a2_refuses_a_set_whose_files_changed_on_disk(tmp_path: Path) -> None:
    """A set file edited after A2 showed it changes the recomputed set_hash: approval refused."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    lock = gate_a.set_dir(run, "A0001") / "files" / "package-lock.json"
    lock.write_bytes(lock.read_bytes() + b" ")
    r = c.post(
        f"/runs/{run.id}/sets/A0001/decision",
        json={"set_hash": s["set_hash"], "decision": "approve", "name": "A"},
    )
    assert r.status_code == 409 and "set_hash" in r.json()["detail"]


def test_a2_refuses_when_a1_was_withdrawn_after_the_set_was_built(tmp_path: Path) -> None:
    """A plan rejected after its set was built makes the set unapprovable."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    decide(c, run, p, "reject")
    r = c.post(
        f"/runs/{run.id}/sets/A0001/decision",
        json={"set_hash": s["set_hash"], "decision": "approve", "name": "A"},
    )
    assert r.status_code == 409 and r.json()["detail"] == "a plan in this set is no longer approved at A1"


def test_without_docker_the_set_lockfile_is_not_prepared_and_cannot_be_approved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The npm relock needs Docker: the set is lockfile_not_prepared and A2 approval is refused (Task 4)."""
    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    p = plan("P0001", "ms", "2.0.0", "2.1.3", plugin="npm")
    run = make_run(tmp_path, [p])
    c = client(tmp_path, plugins.Registry({"npm": REAL.plugins["npm"]}))
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    assert s["status"] == "lockfile_not_prepared" and list(s["files"]) == ["package.json"]
    assert s["notes"] == ["npm relock not_run: repository root: Docker not installed"]
    r = c.post(
        f"/runs/{run.id}/sets/A0001/decision",
        json={"set_hash": s["set_hash"], "decision": "approve", "name": "A"},
    )
    assert r.status_code == 409 and r.json()["detail"] == "set cannot be approved: lockfile not prepared"
    assert (
        c.post(
            f"/runs/{run.id}/sets/A0001/decision",
            json={"set_hash": s["set_hash"], "decision": "reject", "name": "A"},
        ).status_code
        == 200
    )


def test_sets_are_numbered_and_never_rewritten(tmp_path: Path) -> None:
    """A second build is A0002; A0001's stored record stays byte-identical."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    c.post(f"/runs/{run.id}/sets")
    first = (gate_a.set_dir(run, "A0001") / "set.json").read_bytes()
    assert c.post(f"/runs/{run.id}/sets").json()["id"] == "A0002"
    assert (gate_a.set_dir(run, "A0001") / "set.json").read_bytes() == first
    assert PlanSet.model_validate_json(first).id == "A0001"


def test_gates_view_lists_plans_conflicts_decisions_and_sets(tmp_path: Path) -> None:
    """GET /gates returns every plan with its hash, the conflicts, standing decisions and sets."""
    p1, p2 = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "ms", "2.0.0", "3.0.0")
    run = make_run(tmp_path, [p1, p2])
    c = client(tmp_path)
    decide(c, run, p1)
    v = c.get(f"/runs/{run.id}/gates").json()
    assert [(p["id"], p["plan_hash"]) for p in v["plans"]] == [
        ("P0001", p1.plan_hash),
        ("P0002", p2.plan_hash),
    ]
    assert v["conflicts"] == [["P0001", "P0002"]] and v["sets"] == []
    assert [(d["target"], d["decision"]) for d in v["decisions"]] == [("P0001", "approve")]
    assert (
        Approvals.model_validate_json((run.root / "approvals.json").read_text()).decisions[0].by == "Reviewer"
    )


class CrashRelock(FakeRelock):
    """A relock that raises: the set is relock_failed and the error is recorded, never a crash."""

    def refresh_lock(self, ctx: Any, changed: list[str]) -> Any:
        """Fail."""
        raise RuntimeError("npm ERR! ETARGET")


def test_set_failures_are_recorded_statuses_never_crashes(tmp_path: Path) -> None:
    """Stale edit or missing plugin: edit_failed; crashing relock: relock_failed; A2 refuses each."""
    stale = plan("P0001", "ms", "1.9.9", "2.1.3")  # package.json holds 2.0.0
    missing = plan("P0001", "ms", "2.0.0", "2.1.3", plugin="gone")
    ok = plan("P0001", "ms", "2.0.0", "2.1.3")
    cases = [
        (stale, plugins.Registry({"fake": FakeRelock()}), "edit_failed", "fake apply failed: EditError"),
        (missing, plugins.Registry({"fake": FakeRelock()}), "edit_failed", "plugin gone not loaded"),
        (ok, plugins.Registry({"fake": CrashRelock()}), "relock_failed", "fake relock failed: RuntimeError"),
    ]
    for i, (p, reg, status, note) in enumerate(cases):
        tmp = tmp_path / str(i)
        run = make_run(tmp, [p])
        c = client(tmp, reg)
        decide(c, run, p)
        s = c.post(f"/runs/{run.id}/sets").json()
        assert s["status"] == status and any(n.startswith(note) for n in s["notes"]), s["notes"]
        body = {"set_hash": s["set_hash"], "decision": "approve", "name": "A"}
        r = c.post(f"/runs/{run.id}/sets/A0001/decision", json=body)
        assert r.status_code == 409 and r.json()["detail"].startswith("set cannot be approved"), r.text


def test_set_hash_covers_plans_patch_files_and_flags(tmp_path: Path) -> None:
    """Changing any plan hash, the patch digest, a file digest or the relock flags changes set_hash."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    c.post(f"/runs/{run.id}/sets")
    s = gate_a.read_set(run, "A0001")
    base = gate_a.set_hash(s)
    changes = [
        {"plans": [s.plans[0].model_copy(update={"plan_hash": "1" * 64})]},
        {"patch_sha256": "2" * 64},
        {"files": {**s.files, "package-lock.json": "3" * 64}},
        {"relock": [s.relock[0].model_copy(update={"flags": ["relock"]})]},
    ]
    for change in changes:
        assert gate_a.set_hash(s.model_copy(update=change)) != base, change


def test_a1_approval_lapses_when_the_plan_changes(tmp_path: Path) -> None:
    """An approval holds only for the plan_hash it named: a re-planned P0001 (new target) is not approved."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path)
    decide(c, run, p)
    changed = plan("P0001", "ms", "2.0.0", "3.0.0")
    run.write_step("plans", PlansResult(status="ok", plans=[changed]))
    assert gate_a.approved_plans([changed], gate_a.read_approvals(run)) == []
    r = c.post(f"/runs/{run.id}/sets")
    assert r.status_code == 409 and r.json()["detail"] == "no plan is approved at A1"


def test_build_set_refuses_conflicting_plans_even_if_both_stand(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defence in depth: build_set re-checks conflicts in the plans it is given (no approval written)."""
    ms1, ms2 = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "ms", "2.0.0", "3.0.0")
    run = make_run(tmp_path, [ms1, ms2])
    monkeypatch.setattr(gate_a, "approved_plans", lambda plans, approvals: [ms1, ms2])
    with pytest.raises(gate_a.GateError, match="approved plans conflict"):
        gate_a.build_set(run, {}, plugins.Registry({"fake": FakeRelock()}))
    assert not (run.root / "approvals.json").exists()
