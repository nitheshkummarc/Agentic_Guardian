"""core/dbcache.py: snapshots chosen by age, created once, hashed, filled without replacing, pruned."""

import hashlib
import json
from datetime import date
from pathlib import Path

import pytest

from guardian.core import dbcache, proc, scanners, workspace
from guardian.core.models import DbVersions

TODAY = date(2026, 11, 27)
CHECKSUM = "2e9c096bc66d4a8b766ee2d228230440ecd34c5d59714fc92a334cb8567da2c2"


def make_snap(root: Path, day: str, zips: dict[str, bytes] | None = None, grype: bool = True) -> Path:
    """Write a small snapshot folder shaped like the real one: grype/6/import.json and osv zips."""
    snap = root / day
    if grype:
        (snap / "grype" / "6").mkdir(parents=True)
        meta = {
            "digest": "xxh64:73e70a0f40e17a94",
            "source": f"https://grype.example.invalid/db.tar.zst?checksum=sha256%3A{CHECKSUM}",
            "client_version": "v6.1.10",
        }
        (snap / "grype" / "6" / "import.json").write_text(json.dumps(meta), encoding="utf-8")
        (snap / "grype" / "6" / "vulnerability.db").write_bytes(b"db" * 10)
    for eco, data in (zips or {}).items():
        (snap / "osv" / "osv-scalibr" / eco).mkdir(parents=True)
        (snap / "osv" / "osv-scalibr" / eco / "all.zip").write_bytes(data)
    snap.mkdir(parents=True, exist_ok=True)
    return snap


def _ok(argv: tuple[str, ...] = ()) -> proc.ProcResult:
    """A successful process result."""
    return proc.ProcResult(argv, 0, b"", "", 0.0)


def test_select_takes_newest_complete_snapshot_within_age(tmp_path: Path) -> None:
    """The newest dated folder with a Grype database and within max age wins; others are skipped."""
    make_snap(tmp_path, "2026-11-25")
    make_snap(tmp_path, "2026-11-26")
    make_snap(tmp_path, "2026-11-27", grype=False)  # incomplete: no import.json
    (tmp_path / "staging-ab12").mkdir()
    assert dbcache.select(tmp_path, TODAY, 1) == tmp_path / "2026-11-26"
    assert dbcache.select(tmp_path, TODAY, 0) is None
    assert dbcache.select(tmp_path / "missing", TODAY, 5) is None


def test_current_reuses_a_fresh_snapshot_without_download(tmp_path: Path) -> None:
    """A fresh snapshot is returned as is; the updater is never called."""
    snap = make_snap(tmp_path / "db", "2026-11-27")
    calls: list[Path] = []
    got = dbcache.current(
        tmp_path / "db", TODAY, 1, tmp_path / "runs", update=lambda d: (calls.append(d), _ok())[1]
    )
    assert got == snap and calls == []


def _refer(runs: Path, day: str) -> None:
    """Write a run's raw/db_versions.json naming snapshot day."""
    ref = runs / f"run-{day}" / "raw" / "db_versions.json"
    ref.parent.mkdir(parents=True)
    ref.write_text(DbVersions(snapshot=day, grype={}, osv={}).model_dump_json(), encoding="utf-8")


def test_current_creates_today_and_prunes_unreferenced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With none fresh, today's is created; snapshots a run in this run's folder or runs/ names are kept."""
    root, runs, main = tmp_path / "db", tmp_path / "runs", tmp_path / "main-runs"
    for day in ("2026-11-01", "2026-11-02", "2026-11-03"):
        make_snap(root, day)
    _refer(runs, "2026-11-02")
    _refer(main, "2026-11-03")
    monkeypatch.setattr(dbcache.workspace, "RUNS", main)

    def update(dest: Path) -> proc.ProcResult:
        """Stand in for grype db update: write the import.json Grype would."""
        make_snap(dest.parent.parent, dest.parent.name)
        return _ok()

    got = dbcache.current(root, TODAY, 1, runs, update=update)
    assert got == root / "2026-11-27"
    assert sorted(p.name for p in root.iterdir()) == ["2026-11-02", "2026-11-03", "2026-11-27"]


def test_failed_update_raises_and_never_falls_back_to_stale(tmp_path: Path) -> None:
    """A failed download raises DbError and leaves no partial database; the stale snapshot stays unused."""
    make_snap(tmp_path, "2026-11-01")

    def partial(dest: Path) -> proc.ProcResult:
        """Write half a database, then fail like a dropped connection."""
        (dest / "6").mkdir(parents=True)
        (dest / "6" / "vulnerability.db").write_bytes(b"half")
        return proc.ProcResult((), 1, b"", "net down", 0.0)

    with pytest.raises(dbcache.DbError):
        dbcache.current(tmp_path, TODAY, 1, tmp_path / "runs", update=partial)
    assert (tmp_path / "2026-11-01").is_dir()
    assert not (tmp_path / "2026-11-27" / "grype").exists()


def test_versions_records_grype_ids_and_each_zip_hash(tmp_path: Path) -> None:
    """Grype digest, source checksum and import.json hash; one sha256 per OSV ecosystem zip."""
    snap = make_snap(tmp_path, "2026-11-27", {"EcoA": b"aaa", "EcoB": b"bbb"})
    v = dbcache.versions(snap)
    assert v.snapshot == "2026-11-27"
    assert v.grype["digest"] == "xxh64:73e70a0f40e17a94"
    assert v.grype["source_checksum"] == f"sha256:{CHECKSUM}"
    assert v.grype["schema"] == "v6.1.10" and v.grype["db_bytes"] == "20"
    imp = (snap / "grype" / "6" / "import.json").read_bytes()
    assert v.grype["import_sha256"] == hashlib.sha256(imp).hexdigest()
    assert v.osv == {"EcoA": hashlib.sha256(b"aaa").hexdigest(), "EcoB": hashlib.sha256(b"bbb").hexdigest()}


def test_add_missing_osv_never_replaces_an_existing_zip(tmp_path: Path) -> None:
    """Only ecosystems the snapshot lacks move in; an existing zip keeps its bytes."""
    snap = make_snap(tmp_path, "2026-11-27", {"EcoA": b"old"})
    staging = make_snap(tmp_path / "s", "x", {"EcoA": b"new", "EcoB": b"bbb"}, grype=False) / "osv"
    assert dbcache.add_missing_osv(snap, staging) == ["EcoB"]
    assert (snap / "osv" / "osv-scalibr" / "EcoA" / "all.zip").read_bytes() == b"old"
    assert (snap / "osv" / "osv-scalibr" / "EcoB" / "all.zip").read_bytes() == b"bbb"


def test_add_missing_osv_waits_out_a_brief_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A folder rename refused twice (WinError 5 on a freshly written zip) succeeds on a later try (B-069)."""
    snap = make_snap(tmp_path, "2026-11-27")
    staging = make_snap(tmp_path / "s", "x", {"EcoB": b"bbb"}, grype=False) / "osv"
    real, tries, waits = dbcache.os.replace, [], []

    def locked_twice(src: Path, dest: Path) -> None:
        """Refuse the first two renames like Windows does while a scanner reads the new file."""
        tries.append(src)
        if len(tries) <= 2:
            raise PermissionError(13, "Access is denied")
        real(src, dest)

    monkeypatch.setattr(dbcache.os, "replace", locked_twice)
    monkeypatch.setattr(dbcache.time, "sleep", waits.append)
    assert dbcache.add_missing_osv(snap, staging) == ["EcoB"]
    assert len(tries) == 3 and len(waits) == 2
    assert (snap / "osv" / "osv-scalibr" / "EcoB" / "all.zip").read_bytes() == b"bbb"


def test_add_missing_osv_lasting_lock_is_db_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A rename refused on every try is a DbError s3 records, never a crash of the run (B-069)."""
    snap = make_snap(tmp_path, "2026-11-27")
    staging = make_snap(tmp_path / "s", "x", {"EcoB": b"bbb"}, grype=False) / "osv"

    def always_locked(src: Path, dest: Path) -> None:
        """Refuse every rename."""
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(dbcache.os, "replace", always_locked)
    monkeypatch.setattr(dbcache.time, "sleep", lambda s: None)
    with pytest.raises(dbcache.DbError, match="EcoB"):
        dbcache.add_missing_osv(snap, staging)
    assert not (snap / "osv" / "osv-scalibr" / "EcoB").exists()


def test_fill_osv_downloads_into_staging_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The download flag runs only on a staging folder, then removed; the snapshot gains new ecosystems."""
    snap = make_snap(tmp_path, "2026-11-27", {"EcoA": b"old"})
    seen: list[tuple[Path, bool]] = []

    def fake_osv(src: Path, db_dir: Path, download: bool = False) -> proc.ProcResult:
        """Stand in for OSV-Scanner's download: write zips into db_dir."""
        seen.append((db_dir, download))
        for eco, data in (("EcoA", b"newer"), ("EcoC", b"ccc")):
            (db_dir / "osv-scalibr" / eco).mkdir(parents=True)
            (db_dir / "osv-scalibr" / eco / "all.zip").write_bytes(data)
        return _ok()

    monkeypatch.setattr(dbcache.scanners, "osv", fake_osv)
    assert dbcache.fill_osv(snap, tmp_path / "src") == ["EcoC"]
    ((db_dir, download),) = seen
    assert download and not db_dir.is_relative_to(snap) and not db_dir.exists()
    assert (snap / "osv" / "osv-scalibr" / "EcoA" / "all.zip").read_bytes() == b"old"


def test_fill_osv_raises_when_the_download_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A failed download is an error, not an empty success."""
    snap = make_snap(tmp_path, "2026-11-27")
    monkeypatch.setattr(
        dbcache.scanners, "osv", lambda *a, **k: proc.ProcResult((), 127, b"", "net down", 0.0)
    )
    with pytest.raises(dbcache.DbError):
        dbcache.fill_osv(snap, tmp_path / "src")


def test_db_downloads_are_blocked_in_tests(tmp_path: Path) -> None:
    """tests/conftest.py refuses scanner database downloads: a stale temp cache gives DbError (B-036)."""
    with pytest.raises(dbcache.DbError, match="blocked in tests"):
        dbcache.current(tmp_path / "db", date(2026, 12, 6), 1, tmp_path / "runs")
    assert not (tmp_path / "db" / "2026-12-06" / "grype").exists()
    assert scanners.osv(tmp_path, tmp_path, download=True).stderr == "database download blocked in tests"


def test_tests_scan_with_the_pinned_snapshot() -> None:
    """On the workspace cache, tests select the snapshot the known answers were checked on (B-036)."""
    from tests.conftest import TEST_SNAPSHOT

    root = workspace.cache_dir("db")
    if not (root / TEST_SNAPSHOT).is_dir():
        pytest.skip("no cached database snapshot")
    assert dbcache.select(root, date(2030, 1, 1), 36500) == root / TEST_SNAPSHOT
