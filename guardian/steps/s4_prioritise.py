"""s4 prioritise, kind vuln: weighted factors with grades, priors, overrides and bands (Task 3, D59)."""

import json
import re
import tomllib
from collections.abc import Mapping
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx

from guardian.core import evidence, intel, pipeline, plugins, workspace
from guardian.core.context import Ctx
from guardian.core.models import (
    Band,
    Component,
    Factor,
    Grade,
    IntelSource,
    PluginError,
    Priority,
    Reach,
    Reachability,
    S2Result,
    S3Result,
    S4Result,
    Secret,
    Signal,
    StepStatus,
    Vuln,
)

BANDS: tuple[Band, ...] = ("critical", "high", "medium", "low")
# Depend on the installed version: capped at inferred and left out of confidence when it is unconfirmed.
VERSION_FACTORS = ("severity", "exploitability", "fix_availability")
CAPPED: dict[Grade, Grade] = {"verified": "inferred", "heuristic": "inferred"}
INTEL_ROOT = workspace.ROOT / ".cache" / "intel"
SECRET_SEVERITY = tomllib.loads(
    (workspace.ROOT / "guardian" / "rules" / "secret_severity.toml").read_text(encoding="utf-8")
)
# Advisory ids are data (design rule 7); only well-formed CVE ids reach the EPSS query.
CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def band(score: float, bands: Mapping[str, int]) -> Band:
    """Return the band score falls in; below low is info."""
    return next((b for b in BANDS if score >= bands[b]), "info")


def cves(v: Vuln) -> list[str]:
    """Return the finding's well-formed CVE ids (advisory and aliases)."""
    return sorted(i for i in {v.advisory, *v.aliases} if CVE.fullmatch(i))


def _severity(v: Vuln, kind: Mapping[str, Any]) -> tuple[float, Grade, str, list[str]]:
    """Severity: chosen CVSS score (D57), else the label, else the prior."""
    c = v.cvss
    if c is not None and c.score is not None:
        return c.score / 10, "verified", f"CVSS {c.version} base {c.score} ({c.tool}, {c.source})", v.evidence
    if v.severity is not None:
        return (
            kind["label_severity"][v.severity],
            "heuristic",
            f"no CVSS score; label {v.severity}",
            v.evidence,
        )
    return kind["priors"]["severity"], "unknown", "no CVSS score and no label: prior", []


def _exploitability(
    ids: list[str],
    kev: intel.Kev | None,
    epss: Mapping[str, intel.Epss | None] | None,
    prior: float,
    evidence_ids: Mapping[str, str],
) -> tuple[float, Grade, str, list[str], bool | None]:
    """Exploitability: KEV 1.0, else the highest EPSS of the CVEs, else the prior; also KEV listed or None."""
    if not ids:
        return prior, "unknown", "no CVE (KEV and EPSS are keyed by CVE): prior", [], None
    listed = [kev.entries[c] for c in ids if kev is not None and c in kev.entries]
    if listed:
        e = listed[0]
        basis = f"CISA KEV: {e.cve} added {e.date_added}, ransomware use {e.ransomware}"
        return 1.0, "verified", basis, [evidence_ids["kev"]] if "kev" in evidence_ids else [], True
    in_kev = None if kev is None else False
    kev_note = "KEV unavailable" if kev is None else "not in KEV"
    scored = [s for c in ids if epss is not None and (s := epss.get(c)) is not None]
    if scored:
        best = max(scored, key=lambda s: s.epss)
        basis = f"EPSS {best.epss} for {best.cve} ({best.date}); {kev_note}"
        return best.epss, "verified", basis, [evidence_ids["epss"]] if "epss" in evidence_ids else [], in_kev
    why = "EPSS unavailable" if epss is None else f"no EPSS score for {', '.join(ids)}"
    return prior, "unknown", f"{why}; {kev_note}: prior", [], in_kev


def _reachability(
    reach: Reach | Reachability | None,
    comp: Component | None,
    kev_listed: bool | None,
    kind: Mapping[str, Any],
) -> tuple[float, Grade, str, list[str]]:
    """Reachability from the source-search level; R0 only for a direct dependency and never for KEV (D13)."""
    prior, levels = kind["priors"]["reachability"], kind["reachability"]
    info = reach if isinstance(reach, Reachability) else None
    level = reach.level if isinstance(reach, Reachability) else reach
    if level is None:
        return prior, "unknown", "no source search for this package: prior", []
    if level != "R0":
        where = f" at {', '.join(info.sites)}" if info and info.sites else ""
        return (
            levels[level.lower()],
            "heuristic",
            f"{level}{where} (source search, not proof)",
            info.evidence if info else [],
        )
    if kev_listed:
        return prior, "unknown", "R0 not used for a KEV-listed finding: prior", []
    if comp is None or comp.direct is not True:
        return prior, "unknown", "R0 on a package not known to be direct; its parent may load it: prior", []
    return levels["r0"], "heuristic", "R0: no app file imports this direct dependency (not proof)", []


def _exposure(c: Component | None, cfg: Mapping[str, Any]) -> tuple[float, Grade, str, list[str]]:
    """Exposure from the inventory dev flag and [context] internet_facing; unknown dev keeps the prior."""
    kind = cfg["score"]["kinds"]["vuln"]
    if c is None or c.dev is None:
        return kind["priors"]["exposure"], "unknown", "dev or production not known: prior", []
    values = kind["exposure"]
    if c.dev:
        return values["dev"], "verified", "dev-only dependency", c.evidence
    if cfg["context"]["internet_facing"]:
        return values["prod_internet"], "verified", "production dependency, internet_facing", c.evidence
    return values["prod"], "verified", "production dependency", c.evidence


def _fix(v: Vuln) -> tuple[float, Grade, str, list[str]]:
    """Fix availability: 1.0 when a tool lists a fixed version, else 0.0."""
    if v.fixed_in:
        return 1.0, "verified", f"fixed in {', '.join(v.fixed_in)}", v.evidence
    return 0.0, "heuristic", "no tool lists a fixed version", v.evidence


def score_vuln(
    v: Vuln,
    comp: Component | None,
    *,
    kev: intel.Kev | None,
    epss: Mapping[str, intel.Epss | None] | None,
    cfg: Mapping[str, Any],
    reach: Reach | Reachability | None = None,
    evidence_ids: Mapping[str, str] | None = None,
) -> Priority:
    """Score one vuln finding; kev or epss None means that feed is unavailable."""
    kind = cfg["score"]["kinds"]["vuln"]
    priors, weights, ov = kind["priors"], kind["weights"], kind["overrides"]
    level = reach.level if isinstance(reach, Reachability) else reach
    exp_value, exp_grade, exp_basis, exp_ev, kev_listed = _exploitability(
        cves(v), kev, epss, priors["exploitability"], evidence_ids or {}
    )
    parts = {
        "severity": _severity(v, kind),
        "exploitability": (exp_value, exp_grade, exp_basis, exp_ev),
        "reachability": _reachability(reach, comp, kev_listed, kind),
        "exposure": _exposure(comp, cfg),
        "fix_availability": _fix(v),
    }
    confirmed = v.version_source == "inventory"
    factors = []
    for name, weight in weights.items():
        value, grade, basis, ev = parts[name]
        if not confirmed and name in VERSION_FACTORS:
            grade = CAPPED.get(grade, grade)
            basis += "; version chosen by the scanner, not confirmed installed"
        factors.append(Factor(name=name, weight=weight, value=value, grade=grade, basis=basis, evidence=ev))
    confidence = sum(
        f.weight for f in factors if f.grade != "unknown" and (confirmed or f.name not in VERSION_FACTORS)
    )
    raw = round(sum(f.weight * f.value for f in factors), 1)
    final, applied = raw, []
    if kev_listed:
        name = "kev_reachable_floor" if level in ("R1", "R2", "R3") else "kev_unknown_floor"
        if raw < ov[name]:
            final, applied = float(ov[name]), [name]
    elif comp is not None and comp.direct is True and level == "R0" and raw > ov["not_imported_cap"]:
        final, applied = float(ov["not_imported_cap"]), ["not_imported_cap"]
    return Priority(
        finding=v.id,
        kind="vuln",
        score=final,
        raw_score=raw,
        band=band(final, cfg["score"]["bands"]),
        confidence=confidence,
        confirmed=confirmed,
        kev=kev_listed,
        overrides=applied,
        factors=factors,
    )


def score_secret(k: Secret, *, cfg: Mapping[str, Any]) -> Priority:
    """Score one committed secret: severity map, exploitability prior, exposure by place, rotation (D60)."""
    kind = cfg["score"]["kinds"]["secret"]
    label = SECRET_SEVERITY["rules"].get(k.rule)
    severity = label or SECRET_SEVERITY["default"]
    where = "test_or_docs" if k.test_or_docs else "head" if k.at_head else "history_only"
    place = {"test_or_docs": "test or docs path", "head": "at HEAD", "history_only": "only in git history"}
    parts: dict[str, tuple[float, Grade, str, list[str]]] = {
        "severity": (
            kind["label_severity"][severity],
            "heuristic",
            f"{k.rule}: {severity}" + ("" if label else " (not in the map: default)"),
            k.evidence,
        ),
        "exploitability": (
            kind["priors"]["exploitability"],
            "unknown",
            "may still be active; not verified (live verification off, D7): prior",
            [],
        ),
        "exposure": (kind["exposure"][where], "verified", place[where], k.evidence),
        "fix_availability": (1.0, "heuristic", "rotate the credential and remove it (manual plan)", []),
    }
    factors = [
        Factor(
            name=n, weight=w, value=parts[n][0], grade=parts[n][1], basis=parts[n][2], evidence=parts[n][3]
        )
        for n, w in kind["weights"].items()
    ]
    score = round(sum(f.weight * f.value for f in factors), 1)
    return Priority(
        finding=k.id,
        kind="secret",
        score=score,
        raw_score=score,
        band=band(score, cfg["score"]["bands"]),
        confidence=sum(f.weight for f in factors if f.grade != "unknown"),
        confirmed=True,
        kev=None,
        overrides=[],
        factors=factors,
    )


def score_signal(s: Signal, *, cfg: Mapping[str, Any]) -> Priority:
    """Score one signal: severity, pattern, then reachability and exposure by target and dev flag (Task 3)."""
    kind = cfg["score"]["kinds"]["signal"]
    reach, exposure = _signal_place(s, kind)
    parts: dict[str, tuple[float, Grade, str, list[str]]] = {
        "severity": (s.severity, "heuristic", f"{s.rule}: rule base value", s.evidence),
        "exploitability": (
            kind["exploitability"][s.pattern],
            "heuristic",
            "pattern seen in real attacks" if s.pattern == "attack_pattern" else "hygiene",
            [],
        ),
        "reachability": reach,
        "exposure": exposure,
        "fix_availability": (1.0, "heuristic", "pin, remove or restrict it in the file", []),
    }
    factors = [
        Factor(
            name=n, weight=w, value=parts[n][0], grade=parts[n][1], basis=parts[n][2], evidence=parts[n][3]
        )
        for n, w in kind["weights"].items()
    ]
    score = round(sum(f.weight * f.value for f in factors), 1)
    return Priority(
        finding=s.id,
        kind="signal",
        score=score,
        raw_score=score,
        band=band(score, cfg["score"]["bands"]),
        confidence=sum(f.weight for f in factors if f.grade != "unknown"),
        confirmed=True,
        kev=None,
        overrides=[],
        factors=factors,
    )


Part = tuple[float, Grade, str, list[str]]


def _signal_place(s: Signal, kind: Mapping[str, Any]) -> tuple[Part, Part]:
    """Return (reachability, exposure) of a signal: fixed for CI and container; a package uses dev."""
    if s.target != "package":
        where = "CI runner, which holds credentials" if s.target == "ci" else "container image"
        reach: Part = (
            kind["reachability"]["ci_or_dockerfile"],
            "verified",
            f"runs in the {where}",
            s.evidence,
        )
        return reach, (kind["exposure"][s.target], "verified", where, s.evidence)
    if s.dev is None:
        priors = kind["priors"]
        why = "dev or production not known: prior"
        return (priors["reachability"], "unknown", why, []), (priors["exposure"], "unknown", why, [])
    key, why = ("package_dev", "dev-only package") if s.dev else ("package_prod", "production package")
    return (kind["reachability"][key], "verified", why, s.evidence), (
        kind["exposure"][key],
        "verified",
        why,
        s.evidence,
    )


def _keep(run: workspace.Run, store: evidence.Store, name: str, data: bytes, info: dict[str, Any]) -> str:
    """Write raw/intel/<name> once and return its evidence id."""
    path = run.write_raw(f"intel/{name}", data)
    return store.add("intel", f"raw/intel/{name}", {**info, "sha256": evidence.sha256(path)})


def _intel(
    run: workspace.Run,
    cfg: Mapping[str, Any],
    ids: list[str],
    today: date,
    root: Path,
    transport: httpx.BaseTransport | None,
) -> tuple[intel.Kev | None, dict[str, intel.Epss | None] | None, list[IntelSource]]:
    """Look up KEV and EPSS for ids, keep what was used in raw/intel/, and report each feed's status."""
    ic, store = cfg["intel"], evidence.Store(run.root / "evidence.jsonl")
    kev: intel.Kev | None = None
    epss: dict[str, intel.Epss | None] | None = None
    sources = []
    if not ic["kev"]:
        sources.append(IntelSource(name="kev", status="not_run", note="[intel] kev = false"))
    else:
        try:
            kev, path = intel.kev(root, today, ic["cache_days"], cfg["http"], transport)
            eid = _keep(run, store, "kev.json", path.read_bytes(), {"feed": "kev", "catalog": kev.catalog})
            sources.append(
                IntelSource(name="kev", status="ok", day=path.parent.name, version=kev.catalog, evidence=eid)
            )
        except intel.IntelError as e:
            sources.append(IntelSource(name="kev", status="failed", note=str(e)))
    if not ic["epss"]:
        sources.append(IntelSource(name="epss", status="not_run", note="[intel] epss = false"))
    else:
        try:
            epss = intel.epss(root, today, ic["cache_days"], ids, cfg["http"], transport)
            rows = {
                c: None if s is None else {"epss": s.epss, "percentile": s.percentile, "date": s.date}
                for c, s in epss.items()
            }
            dates = ",".join(sorted({s.date for s in epss.values() if s is not None})) or None
            data = json.dumps(rows, indent=1, sort_keys=True).encode()
            eid = _keep(run, store, "epss.json", data, {"feed": "epss", "cves": len(rows)})
            sources.append(IntelSource(name="epss", status="ok", version=dates, evidence=eid))
        except intel.IntelError as e:
            sources.append(IntelSource(name="epss", status="failed", note=str(e)))
    return kev, epss, sources


def _basis(p: Priority, name: str) -> str:
    """Return the basis text of factor name."""
    return next(f.basis for f in p.factors if f.name == name)


def counts(priorities: list[Priority]) -> dict[str, int]:
    """Count findings per band, KEV, EPSS, no CVE, label or no severity, unconfirmed, secrets and signals."""
    out = {"findings": len(priorities)}
    for b in (*BANDS, "info"):
        out[f"band_{b}"] = sum(p.band == b for p in priorities)
    out["kev"] = sum(p.kev is True for p in priorities)
    out["epss_scored"] = sum(_basis(p, "exploitability").startswith("EPSS") for p in priorities)
    out["no_cve"] = sum(_basis(p, "exploitability").startswith("no CVE") for p in priorities)
    out["label_severity"] = sum(_basis(p, "severity").startswith("no CVSS score; label") for p in priorities)
    out["no_severity"] = sum(
        _basis(p, "severity").startswith("no CVSS score and no label") for p in priorities
    )
    out["unconfirmed"] = sum(not p.confirmed for p in priorities)
    out["secrets"] = sum(p.kind == "secret" for p in priorities)
    out["signals"] = sum(p.kind == "signal" for p in priorities)
    return out


def prioritise(
    run: workspace.Run,
    cfg: Mapping[str, Any],
    today: date | None = None,
    transport: httpx.BaseTransport | None = None,
    intel_root: Path | None = None,
    registry: plugins.Registry | None = None,
) -> S4Result:
    """Score every s3 finding and write steps/s4.json; not_run when s3 found nothing it could scan."""
    s3 = run.read_step("s3", S3Result)
    if s3.status in ("not_run", "failed"):
        return _finish(
            run, S4Result(status="not_run", notes=[f"s3 status {s3.status}: no findings to score"])
        )
    comps = {c.purl: c for c in run.read_step("s2", S2Result).components}
    reach, errors = _reach(run, cfg, registry or plugins.Registry(), list(comps.values()))
    ids = sorted({c for v in s3.vulns for c in cves(v)})
    kev, epss, sources = _intel(
        run, cfg, ids, today or datetime.now(UTC).date(), intel_root or INTEL_ROOT, transport
    )
    eids: dict[str, str] = {s.name: s.evidence for s in sources if s.evidence}
    priorities = [
        score_vuln(
            v, comps.get(v.purl), kev=kev, epss=epss, cfg=cfg, reach=reach.get(v.purl), evidence_ids=eids
        )
        for v in s3.vulns
    ]
    priorities += [score_secret(k, cfg=cfg) for k in s3.secrets]
    priorities += [score_signal(s, cfg=cfg) for s in s3.signals]
    priorities.sort(key=lambda p: (-p.score, p.finding))
    notes = [
        f"{s.name} unavailable: {s.note}; exploitability uses the prior"
        for s in sources
        if s.status == "failed"
    ]
    if s3.status == "inconclusive":
        notes.append("s3 inconclusive: a scan did not finish, so findings may be missing")
    status: StepStatus = "inconclusive" if notes else "ok"
    return _finish(
        run,
        S4Result(
            status=status,
            priorities=priorities,
            intel=sources,
            counts={**counts(priorities), **{f"reach_{k}": n for k, n in _levels(reach).items()}},
            plugin_errors=errors,
            notes=notes,
        ),
    )


def _reach(
    run: workspace.Run, cfg: Mapping[str, Any], registry: plugins.Registry, comps: list[Component]
) -> tuple[dict[str, Reachability], list[PluginError]]:
    """Ask each plugin for source-search levels of its components; a failing hook leaves them unknown."""
    ctx = Ctx(run, dict(cfg), evidence.Store(run.root / "evidence.jsonl"), run.root / "src")
    out: dict[str, Reachability] = {}
    errors = []
    for name, plugin in sorted(registry.plugins.items()):
        mine = [c for c in comps if c.type in plugin.purl_types]
        empty: dict[str, Reachability] = {}
        got, err = pipeline.safe(name, "reachability", plugin.reachability, ctx, mine, default=empty)
        out.update(got)
        errors += [err] if err else []
    return out, errors


def _levels(reach: Mapping[str, Reachability]) -> dict[str, int]:
    """Count packages per source-search level."""
    out: dict[str, int] = {}
    for r in reach.values():
        out[r.level] = out.get(r.level, 0) + 1
    return dict(sorted(out.items()))


def _finish(run: workspace.Run, res: S4Result) -> S4Result:
    """Write steps/s4.json and the s4 status in run.json."""
    run.write_step("s4", res)
    pipeline.record_status(run, "s4", res.status)
    return res
