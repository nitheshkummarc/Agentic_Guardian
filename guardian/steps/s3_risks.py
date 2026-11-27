"""s3 risks: Grype and OSV-Scanner on the dated database snapshot, merged by shared advisory ids (D5)."""

import json
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import PurePath
from typing import Any

from guardian.core import binaries, dbcache, evidence, identity, pipeline, proc, scanners, workspace
from guardian.core.models import Component, S2Result, S3Result, ScanRun, Score, Severity, StepStatus, Vuln

GRYPE, OSV = "grype", "osv-scanner"
RAW = {GRYPE: "grype.json", OSV: "osv.json"}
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


def grype_records(doc: dict[str, Any]) -> tuple[list[Record], int]:
    """Turn Grype JSON matches into records; also return how many matches had no purl."""
    out, no_purl = [], 0
    for m in doc.get("matches", []):
        art, vul = m["artifact"], m["vulnerability"]
        if not art.get("purl"):
            no_purl += 1
            continue
        related = m.get("relatedVulnerabilities", [])
        scores = [
            Score(
                tool=GRYPE,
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
                tool=GRYPE,
                purl=art["purl"],
                ids={vul["id"], *(r["id"] for r in related)},
                severity=_severity(vul.get("severity")),
                scores=scores,
                fixed_in=_versions((vul.get("fix") or {}).get("versions") or []),
                summary=_short(desc),
                location=next((loc["path"].lstrip("/") for loc in art.get("locations", [])), None),
                excerpt={
                    "tool": GRYPE,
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
    grype_fix = [f for r in cluster if r.tool == GRYPE for f in r.fixed_in]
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
        "version_assumed": sum(v.version_source == "scanner" for v in vulns),
    }
    for sev in (*RANK, None):
        out[f"severity_{sev or 'unknown'}"] = sum(v.severity == sev for v in vulns)
    return out


def _keep(
    run: workspace.Run, store: evidence.Store, tool: str, res: proc.ProcResult, ok: tuple[int, ...]
) -> tuple[ScanRun, dict[str, Any] | None]:
    """Write the tool's stdout once to raw/ with an evidence record; return its ScanRun and parsed JSON."""
    version = binaries.load_lock()[tool].version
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


def risks(run: workspace.Run, cfg: dict[str, Any], today: date | None = None) -> S3Result:
    """Run s3 vulnerabilities and write steps/s3.json; not_run without an inventory or a snapshot."""
    s2 = run.read_step("s2", S2Result)
    if s2.status != "ok":
        return _finish(
            run, S3Result(status="not_run", notes=[f"s2 status {s2.status}: no inventory to scan"])
        )
    sc = cfg["scanners"]
    try:
        snap = dbcache.current(
            workspace.ROOT / sc["db_cache"],
            today or datetime.now(UTC).date(),
            sc["db_max_age_days"],
            run.root.parent,
        )
    except dbcache.DbError as e:
        return _finish(run, S3Result(status="not_run", notes=[f"no vulnerability database snapshot: {e}"]))
    store = evidence.Store(run.root / "evidence.jsonl")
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
    db = dbcache.versions(snap)
    db_path = run.write_raw("db_versions.json", db.model_dump_json(indent=2).encode())
    store.add(
        "db_snapshot", "raw/db_versions.json", {"snapshot": db.snapshot, "sha256": evidence.sha256(db_path)}
    )
    records: list[Record] = []
    for tool, doc, parse in ((GRYPE, g_doc, grype_records), (OSV, o_doc, None)):
        if doc is None:
            continue
        recs, no_purl = parse(doc) if parse else osv_records(doc, src)
        for r in recs:
            r.evidence = store.add("vuln_match", f"raw/{RAW[tool]}", r.excerpt)
        records += recs
        if no_purl:
            notes.append(f"{tool}: {no_purl} packages without a purl not joined to the inventory")
    vulns = merge(records, s2.components)
    scans = [g_scan, o_scan]
    ok = [s.status == "ok" for s in scans]
    status: StepStatus = "ok" if all(ok) else "inconclusive" if any(ok) else "failed"
    notes += [f"{s.tool} {s.status}: {s.note}" for s in scans if s.status != "ok"]
    return _finish(
        run, S3Result(status=status, vulns=vulns, scans=scans, db=db, counts=counts(vulns), notes=notes)
    )


def _finish(run: workspace.Run, res: S3Result) -> S3Result:
    """Write steps/s3.json and the s3 status in run.json."""
    run.write_step("s3", res)
    pipeline.record_status(run, "s3", res.status)
    return res
