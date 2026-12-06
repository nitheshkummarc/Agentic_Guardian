"""Read package-lock.json and npm-shrinkwrap.json: direct and dev, edges, lock lines, bundled origin."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from guardian.core.models import Component, Edge, Gap, PluginInventory

SOURCE = "npm"
# Peer dependencies are not direct: npm may leave them out (npm 6) or install them for another package.
ROOT_DEP_FIELDS = ("dependencies", "devDependencies", "optionalDependencies")
ENTRY_DEP_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


@dataclass
class Entry:
    """One package in a lockfile at one install path ("node_modules/a/node_modules/b")."""

    key: str
    name: str
    version: str
    line: int | None
    dev: bool
    bundled: bool
    link: bool
    resolved: str | None
    integrity: str | None
    install_script: bool
    # Dependency name -> soft (optional or peer: missing from the lockfile is allowed).
    deps: dict[str, bool]


@dataclass
class Lock:
    """One parsed lockfile: its root, workspace members and installed entries by install path."""

    path: str
    version: int
    root_name: str | None
    root_version: str | None
    # Direct dependency name -> listed only in devDependencies; None when nothing records them.
    root_deps: dict[str, bool] | None
    # The package.json beside the lockfile, None when there is none.
    manifest: str | None = None
    members: dict[str, Entry] = field(default_factory=dict)
    entries: dict[str, Entry] = field(default_factory=dict)


def purl(name: str, version: str) -> str:
    """Return the npm purl the way Syft writes it: scope "@" as %40, version unencoded."""
    return f"pkg:npm/{'%40' + name[1:] if name.startswith('@') else name}@{version}"


def key_lines(text: str) -> dict[tuple[str, ...], int]:
    """Return the 1-based line of every object key in a JSON text, by key path (arrays add no step)."""
    out: dict[tuple[str, ...], int] = {}
    # Frame: [is_object, path, expecting_key, current_key]
    frames: list[list[Any]] = []
    line, i = 1, 0
    while i < len(text):
        ch = text[i]
        if ch == "\n":
            line += 1
        elif ch == '"':
            j = i + 1
            while text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            top = frames[-1] if frames else None
            if top is not None and top[0] and top[2]:
                key = json.loads(text[i : j + 1])
                out[(*top[1], key)] = line
                top[2], top[3] = False, key
            i = j
        elif ch in "{[":
            parent = frames[-1] if frames else None
            path = () if parent is None else (*parent[1], parent[3]) if parent[0] else parent[1]
            frames.append([ch == "{", path, ch == "{", None])
        elif ch in "}]":
            frames.pop()
        elif ch == "," and frames and frames[-1][0]:
            frames[-1][2] = True
        i += 1
    return out


def _entry(key: str, data: dict[str, Any], line: int | None) -> Entry:
    """Build an Entry from a v2/v3 packages record."""
    deps: dict[str, bool] = {}
    for f in ENTRY_DEP_FIELDS:
        for dep in data.get(f) or {}:
            deps[dep] = deps.get(dep, True) and f != "dependencies"
    return Entry(
        key=key,
        name=data.get("name") or key.rsplit("node_modules/", 1)[-1],
        version=str(data.get("version") or ""),
        line=line,
        dev=bool(data.get("dev")),
        bundled=bool(data.get("inBundle")),
        link=bool(data.get("link")),
        resolved=data.get("resolved"),
        integrity=data.get("integrity"),
        install_script=bool(data.get("hasInstallScript")),
        deps=deps,
    )


def root_deps(record: dict[str, Any]) -> dict[str, bool]:
    """Return direct dependency names from a package.json-shaped record, True when only in devDependencies."""
    names: dict[str, bool] = {}
    for f in ROOT_DEP_FIELDS:
        for dep in record.get(f) or {}:
            names[dep] = names.get(dep, True) and f == "devDependencies"
    return names


def parse(rel: str, text: str, manifest: dict[str, Any] | None, manifest_path: str | None = None) -> Lock:
    """Parse one lockfile (v1 nested dependencies, v2 and v3 packages); manifest is its package.json."""
    doc = json.loads(text)
    lines = key_lines(text)
    lock = Lock(
        path=rel,
        version=int(doc.get("lockfileVersion") or 1),
        root_name=doc.get("name"),
        root_version=doc.get("version"),
        root_deps=None,
        manifest=manifest_path,
    )
    if isinstance(doc.get("packages"), dict):
        lock.root_deps = root_deps(doc["packages"].get("") or {})
        for key, data in doc["packages"].items():
            if key:
                e = _entry(key, data, lines.get(("packages", key)))
                (lock.entries if "node_modules/" in key else lock.members)[key] = e
    else:
        _walk_v1(doc.get("dependencies") or {}, "", ("dependencies",), lines, lock)
        if manifest is not None:
            lock.root_deps = root_deps(manifest)
    return lock


def _walk_v1(
    deps: dict[str, Any], prefix: str, at: tuple[str, ...], lines: dict[tuple[str, ...], int], lock: Lock
) -> None:
    """Add v1 nested dependencies by install path; their requires become edges."""
    for name, data in deps.items():
        key = f"{prefix}node_modules/{name}"
        lock.entries[key] = Entry(
            key=key,
            name=name,
            version=str(data.get("version") or ""),
            line=lines.get((*at, name)),
            dev=bool(data.get("dev")),
            bundled=bool(data.get("bundled")),
            link=False,
            resolved=data.get("resolved"),
            integrity=data.get("integrity"),
            install_script=False,
            deps={d: bool(data.get("optional")) for d in data.get("requires") or {}},
        )
        _walk_v1(data.get("dependencies") or {}, key + "/", (*at, name, "dependencies"), lines, lock)


def resolve(lock: Lock, from_key: str, dep: str) -> Entry | None:
    """Return the entry Node loads for dep from from_key: the nearest node_modules on the way up."""
    base = from_key
    while True:
        hit = lock.entries.get(f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}")
        if hit is not None:
            return lock.members.get(hit.resolved or "") if hit.link else hit
        if not base:
            return None
        base = base.rsplit("/", 1)[0] if "/" in base else ""
        if base.endswith("/node_modules") or base == "node_modules":
            base = base[: -len("node_modules")].rstrip("/")


def read_locks(snapshot: Path, rel_paths: list[str]) -> list[Lock]:
    """Parse each lockfile in rel_paths with the package.json beside it."""
    out = []
    for rel in rel_paths:
        path = snapshot / rel
        side = path.with_name("package.json")
        manifest = json.loads(side.read_text(encoding="utf-8")) if side.is_file() else None
        side_rel = side.relative_to(snapshot).as_posix() if manifest is not None else None
        out.append(parse(rel, path.read_text(encoding="utf-8"), manifest, side_rel))
    return out


def build(locks: list[Lock], components: list[Component], evidence: dict[str, str]) -> PluginInventory:
    """Merge lockfile facts into Syft's components; add lockfile-only packages, edges and gaps."""
    by_purl = {c.purl: c for c in components}
    parsed: set[str] = set()
    edges: set[tuple[str, str]] = set()
    gaps: list[Gap] = []
    for lock in locks:
        ev = evidence[lock.path]
        root = purl(lock.root_name, lock.root_version) if lock.root_name and lock.root_version else None
        if root is not None:
            _declared(
                _touch(by_purl, root, lock.root_name or "", lock.root_version or "", lock.path, None, ev),
                lock,
            )
        direct = None if lock.root_deps is None else set(lock.root_deps)
        if direct is not None:
            direct |= {d for m in lock.members.values() for d, soft in m.deps.items() if not soft}
        for e in sorted(lock.entries.values(), key=lambda x: x.key):
            if e.link or not e.version:
                continue
            c = _touch(by_purl, purl(e.name, e.version), e.name, e.version, lock.path, e.line, ev)
            parsed.add(c.purl)
            c.dev = e.dev if c.dev is None else c.dev and e.dev
            c.bundled = e.bundled if c.bundled is None else c.bundled and e.bundled
            if direct is not None:
                hit = e.key == f"node_modules/{e.name}" and e.name in direct
                c.direct = hit if c.direct is None else c.direct or hit
                if hit:
                    _declared(c, lock)
            _edges(lock, e.key, c.purl, e.deps, edges, gaps, f"{e.name}@{e.version} -> ")
        if root is not None:
            parsed.add(root)
            _edges(lock, "", root, dict.fromkeys(lock.root_deps or {}, False), edges, gaps, "")
        for key, m in lock.members.items():
            if m.version:
                parsed.add(purl(m.name, m.version))
                _edges(lock, key, purl(m.name, m.version), m.deps, edges, gaps, f"{m.name}@{m.version} -> ")
    return PluginInventory(
        components=sorted(by_purl.values(), key=lambda c: c.purl),
        edges=[Edge(src=s, dst=d, source=SOURCE) for s, d in sorted(edges) if s != d],
        gaps=gaps,
        # Syft links a name to every installed version of it; the lockfile's resolution is exact (B-037).
        authoritative=sorted(parsed),
    )


def _edges(
    lock: Lock,
    key: str,
    src: str,
    deps: dict[str, bool],
    edges: set[tuple[str, str]],
    gaps: list[Gap],
    label: str,
) -> None:
    """Add src -> resolved dependency edges; a required dependency the lockfile lacks is a gap."""
    for dep, soft in deps.items():
        target = resolve(lock, key, dep)
        if target is not None and target.version:
            edges.add((src, purl(target.name, target.version)))
        elif not soft:
            gaps.append(Gap(path=lock.path, entry=label + dep, reason="dependency not in lockfile"))


def _declared(c: Component, lock: Lock) -> None:
    """Add the package.json that declares a root or direct package to its locations (B-035)."""
    if lock.manifest is not None and lock.manifest not in c.locations:
        c.locations = sorted({*c.locations, lock.manifest})


def _touch(
    by_purl: dict[str, Component], key: str, name: str, version: str, path: str, line: int | None, ev: str
) -> Component:
    """Return the component for key, created when Syft has none; record the lockfile, line and evidence."""
    c = by_purl.get(key)
    if c is None:
        c = by_purl[key] = Component(
            purl=key, type="npm", name=name, version=version, locations=[], found_by=[], evidence=[]
        )
    if path not in c.locations:
        c.locations = sorted({*c.locations, path})
    if SOURCE not in c.found_by:
        c.found_by = [*c.found_by, SOURCE]
    if ev not in c.evidence:
        c.evidence = [*c.evidence, ev]
    if line is not None and path not in c.lines:
        c.lines = {**c.lines, path: line}
    return c
