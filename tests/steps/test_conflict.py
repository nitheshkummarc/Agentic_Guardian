"""Conflicts (D16): one package twice is flagged and only one approved; one shared file is no conflict."""

from pathlib import Path

from guardian.core.models import Edit
from guardian.steps import gate_a, s5_plans
from tests.steps.gates_helpers import client, decide, make_run, plan


def test_same_package_is_flagged_same_file_only_is_not() -> None:
    """ms twice is a conflict; ms and qs both editing package.json are not."""
    ms1, ms2, qs = (
        plan("P0001", "ms", "2.0.0", "2.1.3"),
        plan("P0002", "ms", "2.0.0", "3.0.0"),
        plan("P0003", "qs", "6.0.0", "6.0.4"),
    )
    assert gate_a.conflicts([ms1, ms2, qs]) == [["P0001", "P0002"]]
    assert gate_a.conflicts([ms1, qs]) == []


def test_same_package_through_different_keys_is_a_conflict() -> None:
    """ms by its direct spec and ms by an override touch different keys but one package: flagged."""
    direct = plan("P0001", "ms", "2.0.0", "2.1.3")
    over = plan("P0002", "ms", "2.0.0", "2.1.3")
    edit = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], value="2.1.3")
    over = over.model_copy(update={"edits": [edit]})
    over.plan_hash = s5_plans.plan_hash(over)
    assert gate_a.conflicts([direct, over]) == [["P0001", "P0002"]]


def test_one_override_key_set_two_ways_is_a_conflict() -> None:
    """Two plans for different packages that set the same overrides entry to different values conflict."""
    a = plan("P0001", "debug", "2.6.8", "2.6.9")
    b = plan("P0002", "express", "4.0.0", "4.21.2")
    o1 = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], value="2.1.3")
    o2 = Edit(file="package.json", kind="json_set", path=["overrides", "ms"], value="$ms")
    a = a.model_copy(update={"edits": [*a.edits, o1]})
    b = b.model_copy(update={"edits": [*b.edits, o2]})
    a.plan_hash, b.plan_hash = s5_plans.plan_hash(a), s5_plans.plan_hash(b)
    assert gate_a.conflicts([a, b]) == [["P0001", "P0002"]]
    same = b.model_copy(update={"edits": [b.edits[0], o1]})
    assert gate_a.conflicts([a, same]) == []


def test_manual_plans_never_conflict() -> None:
    """A manual plan for the same package is not a conflict: it can never be approved."""
    ms1 = plan("P0001", "ms", "2.0.0", "2.1.3")
    manual = plan("P0002", "ms", "2.0.0", "2.1.3", kind="manual")
    assert gate_a.conflicts([ms1, manual]) == []


def test_only_one_of_two_conflicting_plans_can_be_approved_through_http(tmp_path: Path) -> None:
    """After P0001 is approved, approving P0002 (same package) is 409; rejecting P0001 frees it."""
    ms1, ms2 = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "ms", "2.0.0", "3.0.0")
    run = make_run(tmp_path, [ms1, ms2])
    c = client(tmp_path)
    assert decide(c, run, ms1).status_code == 200
    r = decide(c, run, ms2)
    assert r.status_code == 409 and r.json()["detail"] == "conflicts with approved plan P0001"
    assert decide(c, run, ms2, "defer").status_code == 200
    assert decide(c, run, ms1, "reject").status_code == 200
    assert decide(c, run, ms2).status_code == 200


def test_plans_touching_one_file_are_both_approved_and_share_a_set(tmp_path: Path) -> None:
    """ms and qs both edit package.json: both approved, one set, one lockfile."""
    ms, qs = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "qs", "6.0.0", "6.0.4")
    run = make_run(tmp_path, [ms, qs])
    c = client(tmp_path)
    assert decide(c, run, ms).status_code == decide(c, run, qs).status_code == 200
    s = c.post(f"/runs/{run.id}/sets").json()
    assert [p["id"] for p in s["plans"]] == ["P0001", "P0002"] and len(s["relock"]) == 1
