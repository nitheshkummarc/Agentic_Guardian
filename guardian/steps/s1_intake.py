"""s1 intake: check the target, record consent, snapshot it, route every manifest to a plugin."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from guardian.core import audit, binaries, gitops, plugins, safety, workspace
from guardian.core.models import (
    Conflict,
    ManifestFile,
    RunMeta,
    S1Result,
    Snapshot,
    Source,
    SourceKind,
    StepStatus,
)

MAX_FILES = 50_000
_MB = 1024 * 1024


def classify(target: str, allowed_hosts: list[str]) -> SourceKind:
    """Return git, zip or folder for target; refuse a disallowed URL or a missing path before any fetch."""
    if "://" in target or target.startswith("git@"):
        safety.check_git_url(target, allowed_hosts)
        return "git"
    path = Path(target)
    if path.is_dir():
        return "folder"
    if path.is_file() and path.suffix.lower() == ".zip":
        return "zip"
    raise FileNotFoundError(f"target is not a folder, a .zip or an allowed git URL: {target}")


def intake(
    target: str,
    *,
    consent_by: str,
    cfg: dict[str, Any],
    runs_dir: Path = workspace.RUNS,
    registry: plugins.Registry | None = None,
    ref: str | None = None,
    base_ref: str | None = None,
) -> tuple[workspace.Run, S1Result]:
    """Run s1 and write steps/s1.json and run.json; return the run and its result."""
    kind = classify(target, cfg["sources"]["allow"])
    consent = safety.consent(consent_by, target)
    reg = (
        registry
        if registry is not None
        else plugins.discover(enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"])
    )
    run = workspace.new_run(runs_dir)
    audit.append(run.root / "audit.jsonl", {"event": "consent", **json.loads(consent.model_dump_json())})
    source = Source(kind=kind, location=target, ref=ref, base_ref=base_ref)
    res = S1Result(
        status="ok",
        source=source,
        consent=consent,
        snapshot=None,
        plugins=sorted(reg.plugins),
        plugin_errors=reg.errors,
    )
    try:
        res.snapshot = _snapshot(kind, target, run, cfg, ref)
    except (safety.SafetyError, gitops.GitError, OSError) as e:
        res.status = "failed"
        res.notes.append(f"snapshot failed: {e}")
        return run, _finish(run, target, res)
    audit.append(
        run.root / "audit.jsonl",
        {"event": "snapshot", "commit": res.snapshot.commit, "history": res.snapshot.history},
    )
    if base_ref is not None:
        res.base_snapshot = _base(run, base_ref, res)
    _route(run.root / "src", reg, res)
    limit = cfg["sources"]["max_mb"] * _MB
    if (size := _tree_bytes(run.root / "src")) > limit:
        res.status = "failed"
        res.notes.append(f"snapshot size {size // _MB} MB over [sources] max_mb {cfg['sources']['max_mb']}")
    if not reg.plugins:
        res.notes.append("no plugins loaded: manifests are found by Syft in s2 (generic)")
    if res.snapshot.history != "full":
        res.notes.append(f"history {res.snapshot.history}: history not scanned")
    return run, _finish(run, target, res)


def _snapshot(
    kind: SourceKind, target: str, run: workspace.Run, cfg: dict[str, Any], ref: str | None
) -> Snapshot:
    """Unpack a zip or clone or copy the target into runs/<id>/src/."""
    src = run.root / "src"
    if kind == "zip":
        if ref is not None:
            raise safety.SafetyError("--ref needs a git target, not a zip")
        safety.safe_unzip(Path(target), src, max_bytes=cfg["sources"]["max_mb"] * _MB, max_files=MAX_FILES)
        return Snapshot(commit=None, history="none")
    return gitops.snapshot(target, src, ref=ref, full_history=cfg["leaks"]["scan_history"])


def _base(run: workspace.Run, base_ref: str, res: S1Result) -> Snapshot | None:
    """Check out base_ref from the local snapshot into base/; record why when it cannot."""
    try:
        return gitops.snapshot(str(run.root / "src"), run.root / "base", ref=base_ref, full_history=True)
    except gitops.GitError as e:
        res.notes.append(f"base snapshot not made, change rules will not run: {e}")
        return None


def _route(src: Path, reg: plugins.Registry, res: S1Result) -> None:
    """Walk src (not .git) and route each file; conflicts and the file cap are recorded."""
    for folder, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for name in sorted(files):
            res.files_seen += 1
            if res.files_seen > MAX_FILES:
                res.notes.append(f"file cap {MAX_FILES} reached; files after it are not routed")
                return
            rel = (Path(folder) / name).relative_to(src).as_posix()
            try:
                hit = reg.route(rel)
            except plugins.RouteConflict as e:
                res.conflicts.append(Conflict(path=rel, plugins=e.plugins))
                continue
            if hit is not None:
                res.manifests.append(ManifestFile(path=rel, kind=hit[1], plugin=hit[0]))


def _tree_bytes(root: Path) -> int:
    """Return the size of the working files under root, .git excluded."""
    total = 0
    for folder, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        total += sum((Path(folder) / f).stat().st_size for f in files)
    return total


def _finish(run: workspace.Run, target: str, res: S1Result) -> S1Result:
    """Write steps/s1.json and run.json with the s1 status."""
    run.write_step("s1", res)
    record_status(run, target, "s1", res.status)
    return res


def record_status(run: workspace.Run, target: str, step: str, status: StepStatus) -> None:
    """Create or update run.json with a step's status and the pinned tool versions."""
    path = run.root / "run.json"
    if path.exists():
        meta = RunMeta.model_validate_json(path.read_text(encoding="utf-8"))
    else:
        tools = {n: p.version for n, p in binaries.load_lock().items()}
        created = datetime.strptime(run.id.split("-")[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        meta = RunMeta(id=run.id, target=target, created=created, tools=tools)
    meta.steps[step] = status
    run.write_json("run.json", meta)
