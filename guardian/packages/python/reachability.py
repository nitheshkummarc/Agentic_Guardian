"""Python reachability: an app import of a distribution's module gives R1; never R0 (import names differ)."""

import os
import re
from pathlib import Path

from guardian.core.context import Ctx
from guardian.core.models import Component, Reachability
from guardian.packages.python.detect import INSTALLED
from guardian.packages.python.inventory import norm

SKIP_DIRS = {".git", "__pycache__", "node_modules", *INSTALLED}
IMPORT = re.compile(r"^[ \t]*import[ \t]+([\w. \t,]+)", re.MULTILINE)
FROM = re.compile(r"^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+\(?([\w \t,*]+)", re.MULTILINE)
MAX_SITES = 5
MAX_FILE_BYTES = 1_000_000


def app_files(root: Path) -> list[str]:
    """Return the app's own .py files under root: no virtual environments or installed packages."""
    out = []
    for folder, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        out += [(Path(folder) / n).relative_to(root).as_posix() for n in sorted(names) if n.endswith(".py")]
    return out


def imports(text: str) -> list[tuple[int, str, list[str]]]:
    """Return (line, top-level module, names bound in the file) per import; relative imports skipped."""
    out = []
    for m in IMPORT.finditer(text):
        n = text.count("\n", 0, m.start()) + 1
        for part in m[1].split(","):
            words = part.split()
            if not words or words[0].startswith("."):
                continue
            bound = words[2] if len(words) == 3 and words[1] == "as" else words[0].split(".")[0]
            out.append((n, words[0].split(".")[0], [bound]))
    for m in FROM.finditer(text):
        if m[1].startswith("."):
            continue
        n = text.count("\n", 0, m.start()) + 1
        names = [p.split()[-1] for p in m[2].split(",") if p.split() and p.strip() != "*"]
        out.append((n, m[1].split(".")[0], names))
    return sorted(out)


def import_sites(root: Path) -> dict[str, list[str]]:
    """Return top-level module -> "file:line" sites that import it."""
    sites: dict[str, list[str]] = {}
    for rel in app_files(root):
        path = root / rel
        if path.stat().st_size > MAX_FILE_BYTES:
            continue
        for n, module, _ in imports(path.read_text(encoding="utf-8", errors="replace")):
            site = f"{rel}:{n}"
            if site not in sites.setdefault(module, []):
                sites[module].append(site)
    return sites


def modules_for(distribution: str) -> set[str]:
    """Module names a distribution is assumed to provide: its name with _ for -, and without "python-"."""
    name = norm(distribution)
    out = {name.replace("-", "_")}
    if name.startswith("python-"):
        out.add(name.removeprefix("python-").replace("-", "_"))
    return out


def sites_for(sites: dict[str, list[str]], distribution: str) -> list[str]:
    """Return the import sites of every module the distribution is assumed to provide."""
    mods = modules_for(distribution)
    return sorted({s for module, found in sites.items() if module.lower() in mods for s in found})


def reachability(ctx: Ctx, components: list[Component]) -> dict[str, Reachability]:
    """R1 when an app file imports the distribution's module; no entry otherwise (unknown, prior kept)."""
    sites = import_sites(ctx.snapshot)
    out: dict[str, Reachability] = {}
    for c in components:
        found = sites_for(sites, c.name)
        if found:
            excerpt = {"package": c.name, "sites": found[:MAX_SITES], "count": len(found)}
            ev = ctx.evidence.add("import_site", f"src/{found[0].rsplit(':', 1)[0]}", excerpt)
            out[c.purl] = Reachability(level="R1", sites=found[:MAX_SITES], evidence=[ev])
    return out
