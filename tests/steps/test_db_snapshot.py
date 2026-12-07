"""s6 reads the snapshot s3 recorded; a missing or changed one gives None (not_run), never another."""

from pathlib import Path

from guardian.core import dbcache
from guardian.core.models import DbVersions, S3Result
from guardian.steps import s6_sandbox
from tests.core.test_dbcache import make_snap
from tests.steps.test_s6_sandbox import CFG, REG, Box, approved_set


def test_recorded_snapshot_is_returned_while_unchanged(tmp_path: Path) -> None:
    """verify() returns the recorded folder even when a newer snapshot exists."""
    old = make_snap(tmp_path, "2026-11-26", {"EcoA": b"aaa"})
    make_snap(tmp_path, "2026-11-27", {"EcoA": b"zzz"})
    assert dbcache.verify(dbcache.versions(old), tmp_path) == old


def test_missing_snapshot_never_falls_back_to_another(tmp_path: Path) -> None:
    """With the recorded folder gone, verify() gives None although a fresh one exists."""
    old = make_snap(tmp_path, "2026-11-26", {"EcoA": b"aaa"})
    make_snap(tmp_path, "2026-11-27", {"EcoA": b"aaa"})
    rec = dbcache.versions(old)
    dbcache.workspace.remove_tree(old)
    assert dbcache.verify(rec, tmp_path) is None


def test_changed_database_is_refused(tmp_path: Path) -> None:
    """A changed OSV zip or Grype import.json makes verify() give None."""
    snap = make_snap(tmp_path, "2026-11-27", {"EcoA": b"aaa"})
    rec = dbcache.versions(snap)
    (snap / "osv" / "osv-scalibr" / "EcoA" / "all.zip").write_bytes(b"changed")
    assert dbcache.verify(rec, tmp_path) is None
    snap2 = make_snap(tmp_path, "2026-11-28", {"EcoA": b"aaa"})
    rec2 = dbcache.versions(snap2)
    (snap2 / "grype" / "6" / "import.json").write_text('{"digest": "xxh64:0"}', encoding="utf-8")
    assert dbcache.verify(rec2, tmp_path) is None


def test_ecosystem_added_later_does_not_break_the_record(tmp_path: Path) -> None:
    """Another run adding an ecosystem zip leaves the recorded ones, so verify() still passes."""
    snap = make_snap(tmp_path, "2026-11-27", {"EcoA": b"aaa"})
    rec = dbcache.versions(snap)
    (snap / "osv" / "osv-scalibr" / "EcoB").mkdir(parents=True)
    (snap / "osv" / "osv-scalibr" / "EcoB" / "all.zip").write_bytes(b"bbb")
    assert dbcache.verify(rec, tmp_path) == snap


def test_bad_snapshot_name_is_refused(tmp_path: Path) -> None:
    """A recorded name that is not a date gives None, even when the path it names holds a valid snapshot."""
    snap = make_snap(tmp_path, "2026-11-27")
    rec = dbcache.versions(snap).model_copy(update={"snapshot": "../2026-11-27"})
    (tmp_path / "db").mkdir()
    assert dbcache.verify(rec, tmp_path / "db") is None


def test_rescan_never_uses_another_snapshot(tmp_path: Path) -> None:
    """s3's recorded snapshot missing from the cache: rescan not_run, never a newer snapshot (D20)."""
    s3 = S3Result(status="ok", vulns=[], db=DbVersions(snapshot="1999-01-01", grype={}, osv={}))
    run = approved_set(tmp_path, s3)
    res = s6_sandbox.validate(run, CFG, REG, "A0001", Box())
    rescan = next(c for c in res.checks if c.name == "rescan")
    assert rescan.status == "not_run" and rescan.detail.startswith("snapshot 1999-01-01 missing or changed")
    assert res.verdict == "PARTIAL"
