"""Python inventory: pins from requirements files, PEP 621 pyproject.toml and Pipfile, gaps for the rest."""

import posixpath
import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from guardian.core.models import Component, Gap, PluginInventory

SOURCE = "python"
UNPINNED = "unpinned: no exact version to inventory"
NOT_REGISTRY = "not a registry requirement (URL, path or VCS)"
EDITABLE = "editable install: no registry version"
CONSTRAINTS = "constraints file not read in v1"
INCLUDE_MISSING = "included requirements file missing or outside the project"
NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
REQ = re.compile(r"^(?P<name>" + NAME.pattern + r")\s*(?:\[[^\]]*\])?\s*(?P<rest>.*)$")
PIN = re.compile(r"^(===?)\s*([^\s*,;]+)$")
# Per-requirement options (--hash, --config-settings) start at the first " -" or " --".
OPTION = re.compile(r"\s+--?[A-Za-z]")
COMMENT = re.compile(r"(^|\s)#.*$")
INCLUDE = re.compile(r"^(?:-r|--requirement)(?:\s*=?\s*)(\S+)$")

Kind = Literal["requirements", "pyproject", "pipfile"]


@dataclass(frozen=True)
class Entry:
    """One dependency line: file, first line, text, PEP 503 name, pinned version or the reason it has none."""

    kind: Kind
    file: str
    line: int
    text: str
    name: str | None
    version: str | None
    hashes: bool = False
    dev: bool | None = None
    reason: str | None = None


def norm(name: str) -> str:
    """PEP 503 name: runs of -, _ and . become one -, lowercased."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_req(kind: Kind, file: str, line: int, text: str, dev: bool | None) -> Entry:
    """Parse one PEP 508 requirement; == and === without a wildcard are pins, anything else gets a reason."""
    hashes = "--hash" in text
    req = OPTION.split(text, maxsplit=1)[0].strip()
    m = REQ.match(req)
    # git+https://..., https://..., ./path: no PEP 508 name in front.
    if m is None or m["rest"].startswith(("+", ":", "/")):
        return Entry(kind, file, line, req, None, None, hashes, dev, NOT_REGISTRY)
    name, rest = norm(m["name"]), m["rest"].split(";", 1)[0].strip()
    if rest.startswith("@"):
        return Entry(kind, file, line, req, name, None, hashes, dev, NOT_REGISTRY)
    specs = [s.strip() for s in rest.strip("()").split(",") if s.strip()]
    pin = PIN.match(specs[0]) if len(specs) == 1 else None
    if pin is None:
        return Entry(kind, file, line, req, name, None, hashes, dev, UNPINNED)
    return Entry(kind, file, line, req, name, pin[2], hashes, dev)


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations, drop comments and blanks; each line keeps its first line number."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        if raw.endswith("\\"):
            buf += raw[:-1] + " "
            continue
        joined = COMMENT.sub("", buf + raw).strip()
        buf = ""
        if joined:
            out.append((start, joined))
    if buf.strip():
        out.append((start, COMMENT.sub("", buf).strip()))
    return out


def requirements(root: Path, rel: str, seen: set[str] | None = None) -> list[Entry]:
    """Entries of one requirements file and the files it includes with -r; each file is read once."""
    seen = set() if seen is None else seen
    if rel in seen:
        return []
    seen.add(rel)
    text = (root / rel).read_text(encoding="utf-8", errors="replace")
    out: list[Entry] = []
    for n, line in _logical_lines(text):
        if not line.startswith("-"):
            out.append(parse_req("requirements", rel, n, line, None))
            continue
        if inc := INCLUDE.match(line):
            target = posixpath.normpath(posixpath.join(posixpath.dirname(rel), inc[1]))
            if target.startswith("..") or posixpath.isabs(target) or not (root / target).is_file():
                out.append(Entry("requirements", rel, n, line, None, None, reason=INCLUDE_MISSING))
            else:
                out += requirements(root, target, seen)
        elif line.startswith(("-c", "--constraint")):
            out.append(Entry("requirements", rel, n, line, None, None, reason=CONSTRAINTS))
        elif line.startswith(("-e", "--editable")):
            out.append(Entry("requirements", rel, n, line, None, None, reason=EDITABLE))
    return out


def _line_of(lines: list[str], start: int, found: Any) -> int:
    """Return the 1-based number of the first line from start where found(line) holds, else start + 1."""
    return next((i + 1 for i in range(start, len(lines)) if found(lines[i])), start + 1)


def pyproject(text: str, rel: str) -> list[Entry]:
    """Entries of [project] dependencies (prod) and optional-dependencies (dev unknown)."""
    project = tomllib.loads(text).get("project") or {}
    lines = text.splitlines()
    groups: list[tuple[list[Any], bool | None]] = [(project.get("dependencies") or [], False)]
    groups += [(deps, None) for deps in (project.get("optional-dependencies") or {}).values()]
    out = []
    for deps, dev in groups:
        for dep in deps:
            n = _line_of(lines, 0, lambda s, d=dep: f'"{d}"' in s or f"'{d}'" in s)
            out.append(parse_req("pyproject", rel, n, dep, dev))
    return out


def pipfile(text: str, rel: str) -> list[Entry]:
    """Entries of [packages] (prod) and [dev-packages] (dev); "*" is unpinned, git and path not registry."""
    doc = tomllib.loads(text)
    lines = text.splitlines()
    out = []
    for section, dev in (("packages", False), ("dev-packages", True)):
        head = _line_of(lines, 0, lambda s, h=f"[{section}]": s.strip() == h)
        for key, value in (doc.get(section) or {}).items():
            n = _line_of(
                lines, head, lambda s, k=key: re.match(rf'^\s*"?{re.escape(k)}"?\s*=', s) is not None
            )
            line = lines[n - 1].strip()
            spec = value.get("version", "") if isinstance(value, dict) else str(value)
            if not spec:  # git, path or file source
                out.append(Entry("pipfile", rel, n, line, norm(key), None, dev=dev, reason=NOT_REGISTRY))
                continue
            entry = parse_req("pipfile", rel, n, key + ("" if spec == "*" else spec), dev)
            out.append(replace(entry, text=line))
    return out


def build(entries: list[Entry], components: list[Component], evidence: dict[str, str]) -> PluginInventory:
    """Mark Syft's pinned components direct with lines; add pins Syft missed; unpinned entries are gaps."""
    # Lists: Syft can give two purls one PEP 503 name and version (B-067).
    by_key: dict[tuple[str, str | None], list[Component]] = {}
    for c in components:
        by_key.setdefault((norm(c.name), c.version), []).append(c)
    out = list(components)
    devs: dict[str, list[bool | None]] = {}
    gaps = []
    for e in entries:
        if e.version is None or e.name is None:
            gaps.append(Gap(path=e.file, entry=e.text, reason=e.reason or UNPINNED))
            continue
        if (e.name, e.version) not in by_key:
            added = Component(
                purl=f"pkg:pypi/{e.name}@{e.version}",
                type="pypi",
                name=e.name,
                version=e.version,
                locations=[],
                found_by=[],
                evidence=[],
            )
            by_key[(e.name, e.version)] = [added]
            out.append(added)
        for c in by_key[(e.name, e.version)]:
            c.locations = sorted({*c.locations, e.file})
            c.lines = {**c.lines, e.file: c.lines.get(e.file, e.line)}
            c.direct = True
            c.found_by = sorted({*c.found_by, SOURCE})
            c.evidence = sorted({*c.evidence, evidence[e.file]})
            devs.setdefault(c.purl, []).append(e.dev)
    for c in out:
        if c.purl in devs:
            flags = devs[c.purl]
            c.dev = False if False in flags else True if all(flags) else None
    return PluginInventory(components=sorted(out, key=lambda c: c.purl), gaps=gaps)
