"""s3 risks: Grype and OSV-Scanner on the dated snapshot, merged (D5); Gitleaks and file rules."""

import json
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path, PurePath
from typing import Any, Literal

import httpx

from guardian.core import (
    binaries,
    context,
    dbcache,
    evidence,
    gitops,
    identity,
    pipeline,
    plugins,
    proc,
    scanners,
    workspace,
)
from guardian.core.context import Ctx
from guardian.core.models import (
    Component,
    PluginError,
    PluginSignals,
    S1Result,
    S2Result,
    S3Result,
    ScanRun,
    Score,
    Secret,
    Severity,
    Signal,
    StepStatus,
    Vuln,
)
from guardian.rules import ci, docker, files
from guardian.steps.s2_inventory import SYFT

GRYPE, OSV = "grype", "osv-scanner"
# Grype on the purls of components no Syft artifact covers (D72); its own label keeps s6 from counting a fix.
GRYPE_PURLS = "grype-purls"
GRYPES = (GRYPE, GRYPE_PURLS)
RAW = {GRYPE: "grype.json", GRYPE_PURLS: "grype-purls.json", OSV: "osv.json"}
PURLS = "plugin-purls.txt"
SEVERITY: dict[str, Severity] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "negligible": "low",
}
RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
NO_SOURCE = "No package sources found"  # OSV-Scanner exit 128


@dataclass
class Record:
    """One advisory as one scanner reported it for one package."""

    tool: str
    purl: str
    ids: set[str]
    severity: Severity | None
    scores: list[Score]
    fixed_in: list[str]
    summary: str | None
    location: str | None
    excerpt: dict[str, Any]
    evidence: str = ""


def _severity(label: str | None) -> Severity | None:
    """Map a scanner severity label to ours; Unknown and missing give None."""
    return SEVERITY.get((label or "").lower())


def _worst(labels: Iterable[Severity | None]) -> Severity | None:
    """Return the highest severity among labels, None when all are unknown."""
    known: list[Severity] = [s for s in labels if s is not None]
    if not known:
        return None
    return max(known, key=lambda s: RANK[s])


def _cvss_version(vector: str, kind: str = "") -> str | None:
    """Return the CVSS version a vector states ("3.1", "4.0"); "2.0" for an unprefixed V2 vector."""
    if vector.startswith("CVSS:"):
        return vector.split("/", 1)[0].removeprefix("CVSS:")
    return "2.0" if kind == "CVSS_V2" else None


def _number(text: str) -> float | None:
    """Return text as a float, None when it is not a number (OSV-Scanner writes "" for no score)."""
    try:
        return float(text)
    except ValueError:
        return None


def choose_cvss(scores: list[Score]) -> Score | None:
    """Pick one score (D57): publisher, then NVD primary, then others; CVSS 3.x, then 4.0, then 2.0."""

    def rank(s: Score) -> tuple[int, int, str]:
        """Order by source, then CVSS version; the vector breaks ties."""
        if s.tool == OSV:
            source = 3  # max_severity: a number with no vector
        elif "/" not in s.source and not s.source.startswith("nvd"):
            source = 0  # the advisory's own record, as on its publisher's page
        else:
            source = 1 if s.source.endswith("/nvd@nist.gov") else 2
        version = {"3": 0, "4": 1, "2": 2}.get((s.version or "")[:1], 3)
        return (source, version, s.vector or "")

    candidates = [s for s in scores if s.score is not None]
    return min(candidates, key=rank) if candidates else None


def _short(text: str | None) -> str | None:
    """Return the first line of advisory text, at most 300 characters."""
    return text.strip().splitlines()[0][:300] if text and text.strip() else None


def _versions(items: Iterable[str]) -> list[str]:
    """Return unique versions in generic version order."""
    return sorted(set(items), key=identity.generic_version_key)


def grype_records(doc: dict[str, Any], tool: str = GRYPE) -> tuple[list[Record], int]:
    """Turn Grype JSON matches into records labelled tool; also return how many matches had no purl."""
    out, no_purl = [], 0
    for m in doc.get("matches", []):
        art, vul = m["artifact"], m["vulnerability"]
        if not art.get("purl"):
            no_purl += 1
            continue
        related = m.get("relatedVulnerabilities", [])
        scores = [
            Score(
                tool=tool,
                source=v.get("namespace", "") + (f"/{c['source']}" if c.get("source") else ""),
                version=c.get("version"),
                vector=c.get("vector"),
                score=c.get("metrics", {}).get("baseScore"),
            )
            for v in (vul, *related)
            for c in v.get("cvss") or []
        ]
        detail = (m.get("matchDetails") or [{}])[0]
        desc = vul.get("description") or next(
            (r["description"] for r in related if r.get("description")), None
        )
        out.append(
            Record(
                tool=tool,
                purl=art["purl"],
                ids={vul["id"], *(r["id"] for r in related)},
                severity=_severity(vul.get("severity")),
                scores=scores,
                fixed_in=_versions((vul.get("fix") or {}).get("versions") or []),
                summary=_short(desc),
                # Purl input gives "locations": null.
                location=next((loc["path"].lstrip("/") for loc in art.get("locations") or []), None),
                excerpt={
                    "tool": tool,
                    "id": vul["id"],
                    "purl": art["purl"],
                    "constraint": detail.get("found", {}).get("versionConstraint"),
                    "matcher": detail.get("matcher"),
                },
            )
        )
    return out, no_purl


def _rel(path: str, src: PurePath) -> str:
    """Return path relative to src; OSV-Scanner may print it without the drive (B-012)."""
    p = path.replace("\\", "/")
    root = str(src).replace("\\", "/").rstrip("/")
    for base in (root, root[len(src.drive) :].lstrip("/")):
        if base and p.lower().startswith(base.lower() + "/"):
            return p[len(base) + 1 :]
    return p


def osv_records(doc: dict[str, Any], src: PurePath) -> tuple[list[Record], int]:
    """Turn OSV-Scanner JSON groups into records, one per group; also return packages without a purl."""
    out, no_purl = [], 0
    for res in doc.get("results") or []:
        location = _rel(res["source"]["path"], src)
        for pkg in res["packages"]:
            p = pkg["package"]
            if not p.get("purl"):
                no_purl += 1
                continue
            by_id = {v["id"]: v for v in pkg.get("vulnerabilities", [])}
            installed = identity.generic_version_key(p.get("version") or "")
            for g in pkg.get("groups", []):
                members = [by_id[i] for i in g["ids"] if i in by_id]
                # OSV records carry vectors only; max_severity is OSV-Scanner's number for the group.
                scores = [
                    Score(
                        tool=OSV,
                        source=v["id"],
                        version=_cvss_version(s["score"], s.get("type", "")),
                        vector=s["score"],
                        score=None,
                    )
                    for v in members
                    for s in v.get("severity") or []
                    if s.get("type", "").startswith("CVSS")
                ]
                if (top := _number(g.get("max_severity") or "")) is not None:
                    scores.append(
                        Score(tool=OSV, source="max_severity", version=None, vector=None, score=top)
                    )
                fixed = [
                    e["fixed"]
                    for v in members
                    for a in v.get("affected", [])
                    if identity.generic_norm_name(a.get("package", {}).get("name", ""))
                    == identity.generic_norm_name(p["name"])
                    for r in a.get("ranges", [])
                    if r.get("type") != "GIT"  # B-022: GIT ranges list commit hashes, not versions
                    for e in r.get("events", [])
                    if "fixed" in e
                ]
                out.append(
                    Record(
                        tool=OSV,
                        purl=p["purl"],
                        ids={*g["ids"], *g.get("aliases", [])},
                        severity=_worst(
                            _severity((v.get("database_specific") or {}).get("severity")) for v in members
                        ),
                        scores=scores,
                        # Fixes below the installed version belong to other release lines.
                        fixed_in=_versions(f for f in fixed if identity.generic_version_key(f) > installed),
                        summary=next((_short(v.get("summary")) for v in members if v.get("summary")), None),
                        location=location,
                        excerpt={"tool": OSV, "ids": sorted(g["ids"]), "purl": p["purl"], "source": location},
                    )
                )
    return out, no_purl


def _plain(purl: str) -> str:
    """Return purl without qualifiers, subpath kept."""
    rest, hash_, subpath = purl.partition("#")
    return rest.split("?", 1)[0] + hash_ + subpath


def _clusters(records: list[Record]) -> list[list[Record]]:
    """Group records whose id sets overlap, transitively."""
    clusters: list[tuple[set[str], list[Record]]] = []
    for rec in records:
        ids, members, rest = set(rec.ids), [rec], []
        for c_ids, c_members in clusters:
            if c_ids & ids:
                ids |= c_ids
                members = c_members + members
            else:
                rest.append((c_ids, c_members))
        clusters = [*rest, (ids, members)]
    return [m for _, m in clusters]


def _primary(advisory_id: str) -> tuple[int, str]:
    """Sort key for the id that names a finding: GHSA first, CVE last."""
    return (0 if advisory_id.startswith("GHSA-") else 2 if advisory_id.startswith("CVE-") else 1, advisory_id)


def _vuln(purl: str, comp: Component | None, cluster: list[Record]) -> Vuln:
    """Build one finding from records of the same advisory on the same package."""
    ids = set().union(*(r.ids for r in cluster))
    advisory = min(ids, key=_primary)
    unique = {s.model_dump_json(): s for r in cluster for s in r.scores}
    scores = [unique[k] for k in sorted(unique)]
    # Grype gives the fix for the matched range; OSV lists every range's fix.
    grype_fix = [f for r in cluster if r.tool in GRYPES for f in r.fixed_in]
    return Vuln(
        id="",
        purl=purl,
        advisory=advisory,
        aliases=sorted(ids - {advisory}),
        found_by=sorted({r.tool for r in cluster}),
        severity=_worst(r.severity for r in cluster),
        scores=scores,
        cvss=choose_cvss(scores),
        fixed_in=_versions(grype_fix or [f for r in cluster for f in r.fixed_in]),
        version_source="inventory" if comp else "scanner",
        locations=comp.locations if comp else sorted({r.location for r in cluster if r.location}),
        summary=next((r.summary for r in sorted(cluster, key=lambda r: r.tool != OSV) if r.summary), None),
        evidence=sorted({r.evidence for r in cluster}),
    )


def merge(records: list[Record], components: list[Component]) -> list[Vuln]:
    """Join records to components by match key and merge each package's records by shared ids (union)."""
    by_key: dict[identity.MatchKey, list[Component]] = {}
    for c in components:
        by_key.setdefault(identity.match_key(c.purl), []).append(c)
    targets: dict[str, tuple[Component | None, list[Record]]] = {}
    for rec in records:
        # No component: the scanner chose the version (B-009), kept visible under its own purl.
        matched: list[Component | None] = [*by_key.get(identity.match_key(rec.purl), [])]
        for comp in matched or [None]:
            key = comp.purl if comp else _plain(rec.purl)
            targets.setdefault(key, (comp, []))[1].append(rec)
    vulns = [
        _vuln(purl, comp, cluster) for purl, (comp, recs) in targets.items() for cluster in _clusters(recs)
    ]
    vulns.sort(key=lambda v: (v.purl, v.advisory))
    for i, v in enumerate(vulns, 1):
        v.id = f"V{i:04d}"
    return vulns


def counts(vulns: list[Vuln]) -> dict[str, int]:
    """Count findings, advisories, one-sided findings, scanner-chosen versions and severities."""
    out = {
        "vulns": len(vulns),
        "advisories": len({v.advisory for v in vulns}),
        "components": len({v.purl for v in vulns}),
        "both": sum(v.found_by == [GRYPE, OSV] for v in vulns),
        "only_grype": sum(v.found_by == [GRYPE] for v in vulns),
        "only_osv": sum(v.found_by == [OSV] for v in vulns),
        "grype_purls": sum(GRYPE_PURLS in v.found_by for v in vulns),
        "version_assumed": sum(v.version_source == "scanner" for v in vulns),
    }
    for sev in (*RANK, None):
        out[f"severity_{sev or 'unknown'}"] = sum(v.severity == sev for v in vulns)
    return out


def _keep(
    run: workspace.Run, store: evidence.Store, tool: str, res: proc.ProcResult, ok: tuple[int, ...]
) -> tuple[ScanRun, dict[str, Any] | None]:
    """Write the tool's stdout once to raw/ with an evidence record; return its ScanRun and parsed JSON."""
    version = binaries.load_lock()[GRYPE if tool in GRYPES else tool].version
    scan = ScanRun(tool=tool, version=version, exit_code=res.exit_code, status="failed")
    if res.stdout:
        path = run.write_raw(RAW[tool], res.stdout)
        scan.evidence = store.add(
            "tool_output",
            f"raw/{RAW[tool]}",
            {"tool": tool, "version": version, "sha256": evidence.sha256(path)},
        )
        if res.exit_code in ok:
            scan.status = "ok"
            return scan, json.loads(res.stdout)
    scan.note = f"exit {res.exit_code}: {(res.stderr or res.error).strip()[-300:]}"
    return scan, None


def risks(
    run: workspace.Run,
    cfg: dict[str, Any],
    today: date | None = None,
    registry: plugins.Registry | None = None,
    transport: httpx.BaseTransport | None = None,
    fetch_root: Path | None = None,
) -> S3Result:
    """Run s3: vulnerabilities, leaks in files and history, rule and plugin signals; write steps/s3.json."""
    store = evidence.Store(run.root / "evidence.jsonl")
    reg = registry or plugins.Registry()
    ctx = Ctx(run, cfg, store, run.root / "src", fetch_root or context.FETCH_ROOT, transport)
    res = _vulnerabilities(run, cfg, store, today)
    leak_status, secrets, leak_scans, leak_notes = leaks(run, cfg, store)
    if leak_status != "not_run":
        secrets = _plugin_leaks(ctx, reg, secrets, res.plugin_errors)
    res.secrets, res.scans, res.notes = secrets, res.scans + leak_scans, res.notes + leak_notes
    res.counts.update(secret_counts(secrets))
    res.signals, signal_notes = signals(run, store, reg, ctx, res)
    res.notes += signal_notes
    res.counts["signals"] = len(res.signals)
    # Leaks switched off by config do not change the status; a leak scan that ran does.
    parts = [res.status, leak_status] if cfg["leaks"]["enabled"] else [res.status]
    res.status = parts[0] if len(set(parts)) == 1 else "inconclusive"
    return _finish(run, res)


def _vulnerabilities(
    run: workspace.Run, cfg: dict[str, Any], store: evidence.Store, today: date | None
) -> S3Result:
    """Scan with Grype and OSV-Scanner and merge; not_run without an inventory or a snapshot."""
    s2 = run.read_step("s2", S2Result)
    if s2.status != "ok":
        return S3Result(status="not_run", notes=[f"s2 status {s2.status}: no inventory to scan"])
    sc = cfg["scanners"]
    try:
        snap = dbcache.current(
            workspace.ROOT / sc["db_cache"],
            today or datetime.now(UTC).date(),
            sc["db_max_age_days"],
            run.root.parent,
        )
    except dbcache.DbError as e:
        return S3Result(status="not_run", notes=[f"no vulnerability database snapshot: {e}"])
    notes = []
    g_scan, g_doc = _keep(run, store, GRYPE, scanners.grype(run.raw_path("syft.json"), snap), ok=(0,))
    src = run.root / "src"
    o_res = scanners.osv(src, dbcache.osv_dir(snap))
    if o_res.exit_code == 127 and dbcache.MISSING_OSV_DB in o_res.stderr:
        try:
            added = dbcache.fill_osv(snap, src)
            notes.append(f"OSV databases added to snapshot {snap.name}: {', '.join(added) or 'none'}")
        except dbcache.DbError as e:
            notes.append(str(e))
        o_res = scanners.osv(src, dbcache.osv_dir(snap))
    o_scan, o_doc = _keep(run, store, OSV, o_res, ok=(0, 1))
    if o_doc is None and o_res.exit_code == 128 and NO_SOURCE in o_res.stderr:
        o_scan.status, o_scan.note = "ok", "no package source OSV-Scanner reads"
    scans, docs = [g_scan, o_scan], [(GRYPE, g_doc), (OSV, o_doc)]
    extra = sorted({c.purl for c in s2.components if SYFT not in c.found_by and c.version})
    if extra:
        listed = run.write_raw(PURLS, "".join(f"{p}\n" for p in extra).encode("utf-8"))
        p_scan, p_doc = _keep(run, store, GRYPE_PURLS, scanners.grype_purls(listed, snap), ok=(0,))
        scans.append(p_scan)
        docs.append((GRYPE_PURLS, p_doc))
    db = dbcache.versions(snap)
    db_path = run.write_raw("db_versions.json", db.model_dump_json(indent=2).encode())
    store.add(
        "db_snapshot", "raw/db_versions.json", {"snapshot": db.snapshot, "sha256": evidence.sha256(db_path)}
    )
    records: list[Record] = []
    for tool, doc in docs:
        if doc is None:
            continue
        recs, no_purl = osv_records(doc, src) if tool == OSV else grype_records(doc, tool)
        for r in recs:
            r.evidence = store.add("vuln_match", f"raw/{RAW[tool]}", r.excerpt)
        records += recs
        if no_purl:
            notes.append(f"{tool}: {no_purl} packages without a purl not joined to the inventory")
    vulns = merge(records, s2.components)
    ok = [s.status == "ok" for s in scans]
    status: StepStatus = "ok" if all(ok) else "inconclusive" if any(ok) else "failed"
    notes += [f"{s.tool} {s.status}: {s.note}" for s in scans if s.status != "ok"]
    return S3Result(
        status=status,
        vulns=vulns,
        scans=scans,
        db=db,
        counts={**counts(vulns), "plugin_purls": len(extra)},
        notes=notes,
    )


def leaks(
    run: workspace.Run, cfg: dict[str, Any], store: evidence.Store
) -> tuple[StepStatus, list[Secret], list[ScanRun], list[str]]:
    """Scan the snapshot for secrets with Gitleaks and rules/files.py; keep no value (Task 2b)."""
    lc = cfg["leaks"]
    if not lc["enabled"]:
        return "not_run", [], [], ["leaks not scanned: [leaks] enabled = false"]
    s1 = run.root / "steps" / "s1.json"
    snap = run.read_step("s1", S1Result).snapshot if s1.is_file() else None
    src = run.root / "src"
    if snap is None or not src.is_dir():
        return "not_run", [], [], ["leaks not scanned: no snapshot"]
    git = (src / ".git").exists()
    history = lc["scan_history"] and git and snap.history == "full"
    notes = []
    if not history:
        why = (
            "[leaks] scan_history = false" if not lc["scan_history"] else "shallow clone" if git else "no git"
        )
        notes.append(f"history not scanned: {why}")
    work = run.root / "work" / "leaks"
    workspace.remove_tree(work)
    ignore = work / "empty-ignore"  # -i target; never holds a .gitleaksignore (D41)
    ignore.mkdir(parents=True)
    texts: dict[str, str | None] = {}

    def at_head(file: str, secret: str) -> bool:
        """Return whether HEAD's copy of file still contains secret (git mode findings)."""
        if file not in texts:
            texts[file] = gitops.show_head(src, file)
        text = texts[file]
        return bool(secret) and text is not None and secret in text

    version = binaries.load_lock()["gitleaks"].version
    found: list[scanners.Leak] = []
    scans: list[ScanRun] = []
    try:
        for mode, path, cap, note in _plan(src, work, history, lc["max_history_commits"], notes):
            res = scanners.gitleaks(mode, path, ignore, lc["max_target_megabytes"], cap)
            scan = ScanRun(
                tool="gitleaks", version=version, exit_code=res.exit_code, status="failed", note=note
            )
            if res.exit_code == 0:
                try:
                    root = path if mode == "dir" else None
                    found += scanners.gitleaks_findings(
                        res.stdout, root, at_head if mode == "git" else _always
                    )
                    scan.status = "ok"
                except (ValueError, KeyError) as e:
                    scan.note = f"{note}; unreadable report: {type(e).__name__}"
            else:
                scan.note = f"{note}; exit {res.exit_code}: {(res.stderr or res.error).strip()[-300:]}"
            scans.append(scan)
    finally:
        workspace.remove_tree(work)
    if any(s.status == "ok" for s in scans):
        raw = run.write_raw("gitleaks.json", json.dumps([f.fields for f in found], indent=1).encode())
        info = {"tool": "gitleaks", "version": version, "sha256": evidence.sha256(raw)}
        eid = store.add("tool_output", "raw/gitleaks.json", info)
        for s in scans:
            s.evidence = eid if s.status == "ok" else None
    notes += [f"gitleaks {s.status}: {s.note}" for s in scans if s.status != "ok"]
    ok = [s.status == "ok" for s in scans]
    status: StepStatus = "ok" if all(ok) else "inconclusive" if any(ok) else "failed"
    return status, _secrets(found, src, git, history, store), scans, notes


def _plan(
    src: Path, work: Path, history: bool, cap: int, notes: list[str]
) -> list[tuple[Literal["git", "dir"], Path, int | None, str]]:
    """Return the Gitleaks runs: git mode on a scan clone; HEAD dir mode when history is off or capped."""
    plan: list[tuple[Literal["git", "dir"], Path, int | None, str]] = []
    capped = False
    if history:
        total = gitops.commit_count(src)
        capped = total > cap
        scope = f"newest {cap} of {total} commits" if capped else f"{total} commits"
        plan.append(
            ("git", gitops.scan_clone(src, work / "history"), cap if capped else None, f"git mode, {scope}")
        )
        if capped:
            notes.append(f"history capped: newest {cap} of {total} commits scanned; HEAD scanned in dir mode")
    if not history or capped:
        # A capped history misses older secrets still at HEAD (v3.8).
        plan.append(("dir", gitops.head_tree(src, work / "head"), None, "dir mode, HEAD only"))
    return plan


def _always(file: str, secret: str) -> bool:
    """Return True: a HEAD tree holds only HEAD content."""
    return True


def _secrets(
    found: list[scanners.Leak], src: Path, git: bool, history: bool, store: evidence.Store
) -> list[Secret]:
    """Turn Gitleaks findings and rules/files.py hits into numbered secrets, one per place."""
    out: dict[tuple[str, int | None, str], Secret] = {}
    for leak in found:
        f = leak.fields
        key = (f.get("File", ""), f.get("StartLine"), f.get("RuleID", ""))
        if key in out:
            continue  # the same HEAD secret from the git and the dir scan
        excerpt = {
            "tool": "gitleaks",
            "rule": key[2],
            "file": key[0],
            "line": key[1],
            "commit": f.get("Commit"),
        }
        out[key] = Secret(
            id="",
            rule=key[2],
            tool="gitleaks",
            description=f.get("Description", ""),
            file=key[0],
            line=key[1],
            commit=f.get("Commit") or None,
            date=f.get("Date") or None,
            at_head=leak.at_head,
            test_or_docs=files.is_test_or_docs(key[0]),
            prefix=leak.prefix,
            fingerprint=f.get("Fingerprint"),
            entropy=f.get("Entropy"),
            tags=f.get("Tags") or [],
            evidence=[store.add("secret_match", "raw/gitleaks.json", excerpt)],
        )
    head, texts = _head_files(src)
    hits = files.file_hits(head, gitops.added_paths(src) if history else [])
    for p, text in texts.items():
        hits += files.content_hits(p, text)
    seen = {(s.file, s.line) for s in out.values() if s.at_head}
    for h in hits:
        if (h.file, h.line) in seen:
            continue  # Gitleaks already found this line
        excerpt = {"tool": "rules", "rule": h.rule, "file": h.file, "line": h.line, "detail": h.detail}
        out[(h.file, h.line, h.rule)] = Secret(
            id="",
            rule=h.rule,
            tool="rules",
            description=h.detail,
            file=h.file,
            line=h.line,
            commit=None,
            date=None,
            at_head=h.at_head,
            test_or_docs=files.is_test_or_docs(h.file),
            prefix=None,
            fingerprint=None,
            entropy=None,
            tags=[],
            evidence=[store.add("secret_match", f"src/{h.file}" if h.at_head else "git history", excerpt)],
        )
    secrets = sorted(out.values(), key=lambda s: (s.file, s.line or 0, s.rule))
    for i, s in enumerate(secrets, 1):
        s.id = f"K{i:04d}"
    return secrets


RULES = tomllib.loads((workspace.ROOT / "guardian" / "rules" / "rules.toml").read_text(encoding="utf-8"))


def signals(
    run: workspace.Run,
    store: evidence.Store,
    registry: plugins.Registry | None = None,
    ctx: Ctx | None = None,
    res: S3Result | None = None,
) -> tuple[list[Signal], list[str]]:
    """Run the Dockerfile and CI rules and each plugin's build-file and package signals at HEAD."""
    src = run.root / "src"
    if not src.is_dir():
        return [], ["signals not checked: no snapshot"]
    out: list[Signal] = []
    notes: list[str] = []
    for p, text in _head_files(src)[1].items():
        if ctx is not None and registry is not None and res is not None:
            target: Literal["ci", "container"] | None = (
                "container" if files.is_dockerfile(p) else "ci" if files.WORKFLOW.fullmatch(p) else None
            )
            for name, plugin in sorted(registry.plugins.items()) if target else []:
                none: list[Signal] = []
                found, err = pipeline.safe(
                    name, "build_file_signals", plugin.build_file_signals, ctx, p, text, target, default=none
                )
                out += found
                res.plugin_errors += [err] if err else []
        for h in docker.hits(p, text) + ci.hits(p, text):
            rule = RULES["rules"][h.rule]
            excerpt = {"rule": h.rule, "file": h.file, "line": h.line, "detail": h.detail}
            out.append(
                Signal(
                    id="",
                    rule=h.rule,
                    title=rule["title"],
                    file=h.file,
                    line=h.line or 0,
                    detail=h.detail,
                    target=rule["target"],
                    pattern=rule["pattern"],
                    severity=rule["severity"],
                    evidence=[store.add("signal_match", f"src/{h.file}", excerpt)],
                )
            )
    if ctx is not None and registry is not None and res is not None:
        comps = run.read_step("s2", S2Result).components if (run.root / "steps" / "s2.json").is_file() else []
        for name, plugin in sorted(registry.plugins.items()):
            mine = [c for c in comps if c.type in plugin.purl_types]
            got, err = pipeline.safe(name, "signals", plugin.signals, ctx, mine, default=PluginSignals())
            out += got.signals
            notes += got.notes
            res.counts.update(got.counts)
            res.plugin_errors += [err] if err else []
    out.sort(key=lambda s: (s.file, s.line, s.rule, s.detail))
    for i, s in enumerate(out, 1):
        s.id = f"S{i:04d}"
    return out, notes


def _plugin_leaks(
    ctx: Ctx, registry: plugins.Registry, secrets: list[Secret], errors: list[PluginError]
) -> list[Secret]:
    """Add each plugin's ecosystem-config secrets at HEAD; a place another tool reported stays one secret."""
    if not registry.plugins:
        return secrets
    paths = _head_files(ctx.snapshot)[0]
    seen = {(s.file, s.line) for s in secrets}
    merged = list(secrets)
    for name, plugin in sorted(registry.plugins.items()):
        nothing: list[Secret] = []
        found, err = pipeline.safe(name, "leaks", plugin.leaks, ctx, paths, default=nothing)
        errors += [err] if err else []
        merged += [k for k in found if (k.file, k.line) not in seen]
        seen |= {(k.file, k.line) for k in found}
    merged.sort(key=lambda s: (s.file, s.line or 0, s.rule))
    for i, s in enumerate(merged, 1):
        s.id = f"K{i:04d}"
    return merged


def _head_files(src: Path) -> tuple[list[str], dict[str, str]]:
    """Return the files at HEAD and the text of each Dockerfile and workflow the rules read."""
    paths = gitops.tracked_paths(src) if (src / ".git").exists() else _walk(src)
    texts = {
        p: (src / p).read_text(encoding="utf-8", errors="replace") for p in paths if files.wants_content(p)
    }
    return paths, texts


def _walk(src: Path) -> list[str]:
    """Return every file under src (a target with no git), as posix paths."""
    return sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())


def secret_counts(secrets: list[Secret]) -> dict[str, int]:
    """Count secrets: all, at HEAD, only in history, in test or docs paths, and by tool."""
    return {
        "secrets": len(secrets),
        "secrets_at_head": sum(s.at_head for s in secrets),
        "secrets_history_only": sum(not s.at_head for s in secrets),
        "secrets_test_or_docs": sum(s.test_or_docs for s in secrets),
        "secrets_gitleaks": sum(s.tool == "gitleaks" for s in secrets),
        "secrets_rules": sum(s.tool == "rules" for s in secrets),
    }


def _finish(run: workspace.Run, res: S3Result) -> S3Result:
    """Write steps/s3.json and the s3 status in run.json."""
    run.write_step("s3", res)
    pipeline.record_status(run, "s3", res.status)
    return res
