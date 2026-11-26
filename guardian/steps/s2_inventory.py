"""s2 inventory: Syft SBOM into components and edges, plugins refine through safe(), gaps recorded."""

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardian.core import binaries, evidence, identity, pipeline, plugins, scanners, workspace
from guardian.core.context import Ctx
from guardian.core.models import Component, Edge, Gap, PluginError, S1Result, S2Result


@dataclass
class Parsed:
    """Components (one per purl), edges between them, and the counts behind them."""

    components: list[Component]
    edges: list[Edge]
    counts: dict[str, int]


def sha256(path: Path) -> str:
    """Return the SHA-256 hex of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_syft(doc: dict[str, Any], evidence_id: str) -> Parsed:
    """Turn Syft native JSON into components merged by purl and dependent -> dependency edges."""
    by_purl: dict[str, Component] = {}
    purl_of: dict[str, str] = {}
    no_purl = 0
    for a in doc.get("artifacts", []):
        if not a.get("purl"):
            no_purl += 1
            continue
        key = identity.canonical(a["purl"])
        purl_of[a["id"]] = key
        paths = [loc["path"].lstrip("/") for loc in a.get("locations", [])]
        if key in by_purl:
            by_purl[key].locations = sorted(set(by_purl[key].locations) | set(paths))
            continue
        by_purl[key] = Component(
            purl=key,
            type=identity.parse_purl(key).type,
            name=a["name"],
            version=a.get("version") or None,
            locations=sorted(set(paths)),
            found_by=["syft"],
            evidence=[evidence_id],
        )
    edges = set()
    for r in doc.get("artifactRelationships", []):
        # Syft: "<parent> dependency-of <child>", so child depends on parent.
        if r.get("type") == "dependency-of" and r["child"] in purl_of and r["parent"] in purl_of:
            src, dst = purl_of[r["child"]], purl_of[r["parent"]]
            if src != dst:
                edges.add((src, dst))
    counts = {
        "syft_artifacts": len(doc.get("artifacts", [])),
        "components": len(by_purl),
        "no_purl": no_purl,
        "edges": len(edges),
    }
    return Parsed(
        sorted(by_purl.values(), key=lambda c: c.purl),
        [Edge(src=s, dst=d, source="syft") for s, d in sorted(edges)],
        counts,
    )


def cdx_counts(cdx: dict[str, Any]) -> dict[str, int]:
    """Count CycloneDX components and the file components among them (filtered by type, never inventoried)."""
    comps = cdx.get("components", [])
    return {"cdx_components": len(comps), "cdx_file_components": sum(c.get("type") == "file" for c in comps)}


def inventory(run: workspace.Run, cfg: dict[str, Any], registry: plugins.Registry) -> S2Result:
    """Run s2 on the s1 snapshot and write steps/s2.json; not_run when s1 has no snapshot."""
    s1 = run.read_step("s1", S1Result)
    if s1.status != "ok" or s1.snapshot is None:
        return _finish(
            run, S2Result(status="not_run", notes=[f"s1 status {s1.status}: no snapshot to inventory"])
        )
    json_out, cdx_out = run.raw_path("syft.json"), run.raw_path("sbom.cdx.json")
    res = scanners.syft(run.root / "src", json_out, cdx_out)
    if res.exit_code != 0:
        note = f"syft exit {res.exit_code}: {(res.stderr or res.error).strip()[-300:]}"
        return _finish(run, S2Result(status="failed", notes=[note]))
    store = evidence.Store(run.root / "evidence.jsonl")
    version = binaries.load_lock()["syft"].version
    raw = {
        p.name: store.add(
            "tool_output", f"raw/{p.name}", {"tool": "syft", "version": version, "sha256": sha256(p)}
        )
        for p in (json_out, cdx_out)
    }
    parsed = parse_syft(json.loads(json_out.read_text(encoding="utf-8")), raw["syft.json"])
    counts = {**parsed.counts, **cdx_counts(json.loads(cdx_out.read_text(encoding="utf-8")))}
    components, errors = _refine(Ctx(run, cfg, store, run.root / "src"), registry, parsed.components)
    out = S2Result(
        status="ok",
        components=components,
        edges=parsed.edges,
        counts=counts,
        raw=raw,
        plugin_errors=errors,
        gaps=_gaps(s1, components),
    )
    if not registry.plugins:
        out.notes.append("direct and dev unknown: no plugin refines Syft's inventory")
    return _finish(run, out)


def _refine(
    ctx: Ctx, registry: plugins.Registry, components: list[Component]
) -> tuple[list[Component], list[PluginError]]:
    """Let each plugin refine the components of its purl types; a failing hook keeps Syft's components."""
    errors = []
    for name, plugin in sorted(registry.plugins.items()):
        # Called even when Syft found none: an ecosystem Syft does not know adds its own (B-018).
        mine = [c for c in components if c.type in plugin.purl_types]
        refined, err = pipeline.safe(name, "inventory", plugin.inventory, ctx, mine, default=mine)
        if err is not None:
            errors.append(err)
        others = [c for c in components if c.type not in plugin.purl_types]
        components = sorted(others + list(refined), key=lambda c: c.purl)
    return components, errors


def _gaps(s1: S1Result, components: list[Component]) -> list[Gap]:
    """Record each routed manifest no component was found in."""
    located = {loc for c in components for loc in c.locations}
    return [
        Gap(path=m.path, reason="no component found in this file")
        for m in s1.manifests
        if m.path not in located
    ]


def _finish(run: workspace.Run, res: S2Result) -> S2Result:
    """Write steps/s2.json and the s2 status in run.json."""
    run.write_step("s2", res)
    pipeline.record_status(run, "s2", res.status)
    return res
