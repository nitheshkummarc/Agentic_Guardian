"""Shared dated vulnerability-database snapshots .cache/db/<day>/: select, create, hash, prune (D20, D44)."""

import json
import os
import re
import secrets
import time
from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from guardian.core import evidence, proc, scanners, workspace
from guardian.core.models import DbVersions

DAY = re.compile(r"\d{4}-\d{2}-\d{2}")
# OSV-Scanner 2.7.1 stderr when an ecosystem's offline database is absent (exit 127).
MISSING_OSV_DB = "no offline version of the OSV database is available"
# Waits 1+2+3+4 s at most for a fresh zip's brief lock (B-069).
MOVE_TRIES = 5


class DbError(Exception):
    """No usable database snapshot: none fresh enough and creating one failed."""


def _import_json(snap: Path) -> Path | None:
    """Return Grype's import.json in snap (under its schema folder), or None."""
    return next(iter(sorted((snap / "grype").glob("*/import.json"))), None)


def osv_dir(snap: Path) -> Path:
    """Return the OSV-Scanner offline database folder of a snapshot."""
    return snap / "osv"


def select(root: Path, today: date, max_age_days: int) -> Path | None:
    """Return the newest snapshot under root with a Grype database and a day within max_age_days, or None."""
    oldest = today - timedelta(days=max_age_days)
    days = sorted((p for p in root.glob("*") if DAY.fullmatch(p.name)), reverse=True) if root.is_dir() else []
    for snap in days:
        if date.fromisoformat(snap.name) >= oldest and _import_json(snap) is not None:
            return snap
    return None


def current(
    root: Path,
    today: date,
    max_age_days: int,
    runs_dir: Path,
    update: Callable[[Path], proc.ProcResult] = scanners.grype_db_update,
) -> Path:
    """Return a fresh snapshot; otherwise create today's with update, then prune unreferenced ones."""
    snap = select(root, today, max_age_days)
    if snap is not None:
        return snap
    snap = root / today.isoformat()
    res = update(snap / "grype")
    if res.exit_code != 0 or _import_json(snap) is None:
        workspace.remove_tree(snap / "grype")  # a partial download is never selected later
        # No fallback to an older snapshot: s3 is not_run instead (D20).
        raise DbError(f"grype db update exit {res.exit_code}: {(res.stderr or res.error).strip()[-300:]}")
    # Runs in runs/ count even when this run lives elsewhere.
    prune(root, (runs_dir, workspace.RUNS), keep=snap)
    return snap


def fill_osv(snap: Path, src: Path) -> list[str]:
    """Download the OSV databases src needs into a staging folder; move in only ecosystems snap lacks."""
    # --download-offline-databases replaces an existing zip that differs from the remote, so never on snap.
    staging = workspace.cache_dir("db", f"staging-{secrets.token_hex(4)}")
    try:
        res = scanners.osv(src, staging, download=True)
        if res.exit_code not in (0, 1):
            raise DbError(f"osv-scanner database download exit {res.exit_code}: {res.stderr.strip()[-300:]}")
        return add_missing_osv(snap, staging)
    finally:
        workspace.remove_tree(staging)


def add_missing_osv(snap: Path, staging: Path) -> list[str]:
    """Move ecosystem folders snap lacks from staging into snap; existing ones are never replaced."""
    added = []
    for eco in sorted((staging / "osv-scalibr").glob("*")):
        dest = osv_dir(snap) / "osv-scalibr" / eco.name
        if (eco / "all.zip").is_file() and not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            _move(eco, dest)
            added.append(eco.name)
    return added


def _move(src: Path, dest: Path) -> None:
    """Rename src to dest, retrying while Windows refuses it (WinError 5); DbError when it never succeeds."""
    # Seen on Windows 11: the first rename after the download fails, one 2 s later works (B-069).
    for i in range(MOVE_TRIES):
        try:
            os.replace(src, dest)
            return
        except PermissionError as e:
            if i == MOVE_TRIES - 1:
                raise DbError(f"could not move OSV database {src.name} into the snapshot: {e}") from e
            time.sleep(i + 1)


def versions(snap: Path) -> DbVersions:
    """Return the snapshot id and hashes: Grype import.json digest and checksums, sha256 of each OSV zip."""
    imp = _import_json(snap)
    if imp is None:
        raise DbError(f"no Grype database in snapshot {snap.name}")
    meta = json.loads(imp.read_text(encoding="utf-8"))
    checksum = parse_qs(urlparse(meta.get("source", "")).query).get("checksum", [""])[0]
    db = imp.parent / "vulnerability.db"
    grype = {
        "schema": str(meta.get("client_version", "")),
        "digest": str(meta.get("digest", "")),
        "source_checksum": checksum,
        "import_sha256": evidence.sha256(imp),
        # The 3.6 GB database is not hashed; import.json carries its digest.
        "db_bytes": str(db.stat().st_size) if db.is_file() else "",
    }
    osv = {z.parent.name: evidence.sha256(z) for z in sorted(osv_dir(snap).glob("osv-scalibr/*/all.zip"))}
    return DbVersions(snapshot=snap.name, grype=grype, osv=osv)


def verify(recorded: DbVersions, root: Path) -> Path | None:
    """Return the recorded snapshot while its recorded hashes match, else None; never another snapshot."""
    snap = root / recorded.snapshot
    if not DAY.fullmatch(recorded.snapshot) or _import_json(snap) is None:
        return None
    now = versions(snap)
    if now.grype != recorded.grype:
        return None
    # Ecosystems added later by another run do not change the recorded ones.
    if any(now.osv.get(eco) != digest for eco, digest in recorded.osv.items()):
        return None
    return snap


def prune(root: Path, runs_dirs: tuple[Path, ...], keep: Path) -> list[str]:
    """Delete dated snapshots no run under runs_dirs references, except keep; return the deleted days."""
    used = {keep.name}
    for rec in (r for d in runs_dirs for r in d.glob("*/raw/db_versions.json")):
        used.add(DbVersions.model_validate_json(rec.read_text(encoding="utf-8")).snapshot)
    gone = []
    for snap in sorted(root.glob("*")):
        if DAY.fullmatch(snap.name) and snap.name not in used:
            workspace.remove_tree(snap)
            gone.append(snap.name)
    return gone
