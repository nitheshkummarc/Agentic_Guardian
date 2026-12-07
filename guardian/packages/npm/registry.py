"""archive_ref: tarball URL and published hashes for name@version from the configured npm registry."""

import re
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import quote

from guardian.core import fetch
from guardian.core.context import Ctx
from guardian.core.models import ArchiveRef

SHASUM = re.compile(r"[0-9a-f]{40}")


def base_url(ctx: Ctx) -> str:
    """Return the configured registry URL with one trailing slash."""
    return str(ctx.config["registries"]["npm"]).rstrip("/") + "/"


def archive_ref(ctx: Ctx, name: str, version: str) -> ArchiveRef:
    """Ask the registry for name@version; raise FetchError when it fails or answers for another package."""
    url = f"{base_url(ctx)}{quote(name, safe='@')}/{quote(version, safe='')}"
    doc = fetch.registry_json(url, cache=ctx.fetch_root, http_cfg=ctx.config["http"], transport=ctx.transport)
    dist = doc.get("dist") if isinstance(doc, dict) else None
    if not isinstance(dist, dict) or doc.get("name") != name or doc.get("version") != version:
        raise fetch.FetchError(f"registry answer for {name}@{version} has no matching dist")
    hashes = fetch.parse_sri(dist.get("integrity"))
    shasum = str(dist.get("shasum") or "").lower()
    if SHASUM.fullmatch(shasum):
        hashes.setdefault("sha1", shasum)
    return ArchiveRef(name=name, version=version, url=str(dist.get("tarball") or ""), hashes=hashes)


def previous_release(ctx: Ctx, name: str, version: str, key: Callable[[str], Any]) -> str | None:
    """Return the highest published version below version in key order (D75); None when there is none."""
    url = f"{base_url(ctx)}{quote(name, safe='@')}"
    doc = fetch.registry_json(url, cache=ctx.fetch_root, http_cfg=ctx.config["http"], transport=ctx.transport)
    versions = doc.get("versions") if isinstance(doc, dict) else None
    below = [v for v in (versions or {}) if isinstance(v, str) and key(v) < key(version)]
    return max(below, key=key, default=None)


def created(ctx: Ctx, name: str) -> datetime | None:
    """Return when name was first published on the registry (time.created), or None when unknown."""
    url = f"{base_url(ctx)}{quote(name, safe='@')}"
    try:
        doc = fetch.registry_json(
            url, cache=ctx.fetch_root, http_cfg=ctx.config["http"], transport=ctx.transport
        )
    except fetch.FetchError:
        return None
    t = doc.get("time") if isinstance(doc, dict) else None
    value = t.get("created") if isinstance(t, dict) else None
    try:
        return datetime.fromisoformat(value) if isinstance(value, str) else None
    except ValueError:
        return None
