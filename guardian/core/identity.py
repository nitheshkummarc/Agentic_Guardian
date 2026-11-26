"""Package URLs (purl) and the generic name and version rules plugins can override."""

import re
from dataclasses import dataclass
from urllib.parse import unquote


@dataclass(frozen=True)
class Purl:
    """A parsed purl: type, namespace (None if absent), name and version (None if absent)."""

    type: str
    namespace: str | None
    name: str
    version: str | None


def parse_purl(purl: str) -> Purl:
    """Parse pkg:type/namespace/name@version; qualifiers and subpath are dropped."""
    if not purl.startswith("pkg:"):
        raise ValueError(f"not a purl: {purl!r}")
    body = purl[4:].split("#", 1)[0].split("?", 1)[0].strip("/")
    type_, _, path = body.partition("/")
    if not type_ or not path:
        raise ValueError(f"purl needs a type and a name: {purl!r}")
    *ns, last = path.split("/")
    name, at, version = last.rpartition("@") if "@" in last else (last, "", "")
    if not name:
        raise ValueError(f"purl has no name: {purl!r}")
    namespace = "/".join(unquote(p) for p in ns) or None
    return Purl(type_.lower(), namespace, unquote(name), unquote(version) if at else None)


def canonical(purl: str) -> str:
    """Return the purl without qualifiers or subpath: the component key."""
    return purl.split("#", 1)[0].split("?", 1)[0]


def generic_norm_name(name: str) -> str:
    """Lowercase a package name (generic default, DESIGN.md section 6)."""
    return name.lower()


def generic_version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Order versions by numeric parts, text parts after numbers (heuristic default)."""
    parts = re.split(r"[.\-+_]", version.lstrip("vV"))
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p)
