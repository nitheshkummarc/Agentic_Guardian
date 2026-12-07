"""s6 refuses a set changed after A2 (set_hash), and installs the A2 lockfile byte for byte."""

from pathlib import Path

from guardian.steps import gate_a, s6_sandbox
from tests.steps.test_s6_sandbox import CFG, REG, Box, approved_set, checks


def test_s6_refuses_a_set_changed_after_a2(tmp_path: Path) -> None:
    """steps/test_set_hash: a set file edited after A2 changes the recomputed set_hash; s6 refuses it."""
    run = approved_set(tmp_path)
    lock = gate_a.set_dir(run, "A0001") / "files" / "package-lock.json"
    lock.write_bytes(lock.read_bytes().replace(b"2.1.3", b"2.1.4"))
    box = Box()
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    assert (
        res.status == "not_run"
        and box.calls == []
        and res.notes == ["set A0001 changed since A2: set_hash differs"]
    )


def test_s6_installs_the_a2_lockfile_byte_for_byte(tmp_path: Path) -> None:
    """The applied lockfile equals the A2 file; an install that changes it fails the install check."""
    run = approved_set(tmp_path)
    stored = (gate_a.set_dir(run, "A0001") / "files" / "package-lock.json").read_bytes()
    res = s6_sandbox.validate(run, CFG, REG, "A0001", Box())
    assert checks(res)["apply"] == "pass" and checks(res)["install"] == "pass"
    work = next((run.root / "work" / "s6").iterdir()) / "install"
    assert (work / "package-lock.json").read_bytes() == stored
    res = s6_sandbox.validate(run, CFG, REG, "A0001", Box(touch_lock=True))
    install = next(c for c in res.checks if c.name == "install")
    assert (install.status, install.detail, res.verdict) == (
        "fail",
        "install changed package-lock.json",
        "FAILED",
    )
