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
    """Return the component key: qualifiers sorted, subpath kept (both identify a package, B-016)."""
    rest, hash_, subpath = purl.partition("#")
    base, q, quals = rest.partition("?")
    if q:
        base += "?" + "&".join(sorted(quals.split("&")))
    return base + (hash_ + subpath if hash_ else "")


MatchKey = tuple[str, str | None, str, tuple[tuple[int, int | str], ...], str]


def match_key(purl: str) -> MatchKey:
    """Return the scanner-to-component join key: no qualifiers, generic name and version, subpath kept."""
    p = parse_purl(purl)
    # OSV-Scanner writes Go versions without the "v" Syft keeps; the version key strips it (B-019).
    version = generic_version_key(p.version) if p.version else ()
    namespace = p.namespace.lower() if p.namespace else None
    return (p.type, namespace, generic_norm_name(p.name), version, purl.partition("#")[2])


def generic_norm_name(name: str) -> str:
    """Lowercase a package name (generic default, DESIGN.md section 6)."""
    return name.lower()


def generic_version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Order versions by numeric parts, text parts after numbers (heuristic default)."""
    parts = re.split(r"[.\-+_]", version.lstrip("vV"))
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p)
