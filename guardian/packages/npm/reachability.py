"""npm reachability: app imports give R1; a direct dependency never imported is R0 (D61)."""

import os
import re
from pathlib import Path

from guardian.core.context import Ctx
from guardian.core.models import Component, Reachability

SOURCE_EXT = (".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx")
SKIP_DIRS = {".git", "node_modules", "bower_components"}
SPECIFIER = re.compile(
    r"""\brequire\s*\(\s*['"]([^'"\n]+)['"]\s*\)"""
    r"""|\bimport\s*\(\s*['"]([^'"\n]+)['"]"""
    r"""|\b(?:import|export)\s+(?:[^'";]*?\s+from\s+)?['"]([^'"\n]+)['"]"""
)
MAX_SITES = 5
MAX_FILE_BYTES = 1_000_000


def package_of(specifier: str) -> str | None:
    """Return the package a module specifier loads, or None for relative, absolute and node: built-ins."""
    if specifier.startswith((".", "/", "node:")) or ":" in specifier:
        return None
    parts = specifier.split("/")
    return "/".join(parts[:2]) if specifier.startswith("@") and len(parts) > 1 else parts[0]


def app_files(root: Path) -> list[str]:
    """Return the app's own source files under root: no installed packages, no minified bundles."""
    out = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            if name.endswith(SOURCE_EXT) and not name.endswith(".min.js"):
                out.append((Path(folder) / name).relative_to(root).as_posix())
    return out


def import_sites(root: Path) -> dict[str, list[str]]:
    """Return package name -> "file:line" sites that require or import it."""
    sites: dict[str, list[str]] = {}
    for rel in app_files(root):
        path = root / rel
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in SPECIFIER.finditer(text):
            spec = next(g for g in m.groups() if g)
            if (pkg := package_of(spec)) is not None:
                start = m.start(m.lastindex or 0)
                sites.setdefault(pkg, []).append(f"{rel}:{text.count(chr(10), 0, start) + 1}")
    return sites


def reachability(ctx: Ctx, components: list[Component], top: dict[str, set[str]]) -> dict[str, Reachability]:
    """R1 for the version an app import loads (top-level node_modules); R0 for an unimported direct one."""
    sites = import_sites(ctx.snapshot)
    out: dict[str, Reachability] = {}
    for c in components:
        found = sites.get(c.name, [])
        # App imports load node_modules/<name>; nested copies of other versions are loaded by their parents.
        loaded = c.version in top[c.name] if c.name in top else True
        if found and loaded:
            excerpt = {"package": c.name, "sites": found[:MAX_SITES], "count": len(found)}
            ev = ctx.evidence.add("import_site", f"src/{found[0].rsplit(':', 1)[0]}", excerpt)
            out[c.purl] = Reachability(level="R1", sites=found[:MAX_SITES], evidence=[ev])
        elif not found and c.direct is True:
            out[c.purl] = Reachability(level="R0")
    return out
