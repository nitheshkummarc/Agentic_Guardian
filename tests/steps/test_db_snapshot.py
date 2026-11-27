"""s6 reads the snapshot s3 recorded; a missing or changed one gives None (not_run), never another."""

from pathlib import Path

from guardian.core import dbcache
from tests.core.test_dbcache import make_snap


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
