"""npm package signals: typosquat, install scripts, non-registry source, integrity against the registry."""

import re
import tomllib
from collections.abc import Callable
from functools import cache
from pathlib import Path
from typing import Any

from guardian.core import fetch
from guardian.core.context import Ctx
from guardian.core.models import ArchiveRef, Component, PluginSignals, Signal
from guardian.packages.npm import inventory, registry

HERE = Path(__file__).parent
RULES: dict[str, Any] = tomllib.loads((HERE / "rules.toml").read_text(encoding="utf-8"))
SCOPE_REGISTRY = re.compile(r"^\s*(@[^:\s]+):registry\s*=", re.M)
WEAK_LISTED = 5


@cache
def popular() -> frozenset[str]:
    """Return the high-impact package names from data/popular.txt (D62)."""
    lines = (HERE / "data" / "popular.txt").read_text(encoding="utf-8").splitlines()
    return frozenset(n for n in lines if n and not n.startswith("#"))


def distance(a: str, b: str, limit: int) -> int:
    """Edit distance with adjacent swaps (optimal string alignment); returns limit + 1 once past limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def lookalikes(name: str, max_distance: int) -> list[str]:
    """Return popular names within the typosquat distance of name; none when name is itself popular."""
    t = RULES["typosquat"]
    if name in popular() or len(name) < t["min_length"]:
        return []
    limit = max_distance if len(name) >= t["long_name"] else 1
    by_len = _popular_by_length()
    near = (p for n in range(len(name) - limit, len(name) + limit + 1) for p in by_len.get(n, ()))
    return sorted(p for p in near if 0 < distance(name, p, limit) <= limit)


@cache
def _popular_by_length() -> dict[int, tuple[str, ...]]:
    """Group popular names by length: an edit distance d only reaches names within d characters."""
    out: dict[int, list[str]] = {}
    for n in popular():
        out.setdefault(len(n), []).append(n)
    return {k: tuple(v) for k, v in out.items()}


def _signal(
    ctx: Ctx,
    rule: str,
    lock: str,
    line: int | None,
    detail: str,
    comp: Component | None,
    extra: dict[str, Any],
) -> Signal:
    """Build one package signal with an evidence record pointing at the lockfile entry."""
    meta = RULES["rules"][rule]
    excerpt = {"rule": rule, "file": lock, "line": line, "detail": detail, **extra}
    return Signal(
        id="",
        rule=rule,
        title=meta["title"],
        file=lock,
        line=line or 0,
        detail=detail,
        target="package",
        pattern=meta["pattern"],
        severity=meta["severity"],
        evidence=[ctx.evidence.add("signal_match", f"src/{lock}", excerpt)],
        purl=comp.purl if comp else None,
        dev=comp.dev if comp else None,
    )


def private_scopes(ctx: Ctx) -> set[str]:
    """Return scopes any .npmrc in the snapshot maps to its own registry; they are never queried (D63)."""
    scopes: set[str] = set()
    for rc in ctx.snapshot.rglob(".npmrc"):
        if ".git" not in rc.relative_to(ctx.snapshot).parts:
            scopes |= set(SCOPE_REGISTRY.findall(rc.read_text(encoding="utf-8", errors="replace")))
    return scopes


def signals(
    ctx: Ctx,
    locks: list[inventory.Lock],
    components: list[Component],
    archive_ref: Callable[[Ctx, str, str], ArchiveRef],
) -> PluginSignals:
    """Check every lockfile entry; registry queries follow the D63 privacy rule and are counted."""
    comps = {c.purl: c for c in components}
    settings = ctx.config.get("plugin_settings", {}).get("npm", {})
    public = str(ctx.config["registries"]["npm"]).rstrip("/") + "/"
    private = tuple(str(r).rstrip("/") + "/" for r in settings.get("private_registries", []))
    scopes = private_scopes(ctx)
    distance_limit = int(settings.get("typosquat_distance", 2))
    out = PluginSignals(counts=dict.fromkeys(COUNTS, 0))
    for lock in locks:
        own = {lock.root_name} | {m.name for m in lock.members.values()}
        weak: list[str] = []
        for e in sorted(lock.entries.values(), key=lambda x: x.key):
            if e.link or not e.version:
                continue
            comp = comps.get(inventory.purl(e.name, e.version))

            def add(
                rule: str,
                detail: str,
                extra: dict[str, Any],
                line: int | None = e.line,
                path: str = lock.path,
                comp: Component | None = comp,
            ) -> None:
                """Append one signal for this entry."""
                out.signals.append(_signal(ctx, rule, path, line, detail, comp, extra))

            source = None if e.bundled else _foreign_source(e, (public, *private))
            private_name = e.name in own or e.name.split("/", 1)[0] in scopes
            # No resolved URL: origin unknown, so the name is never sent (D63).
            private_entry = private_name or not e.resolved or bool(private and e.resolved.startswith(private))
            # Typosquats target names people type: direct or unknown, never known-transitive.
            near = lookalikes(e.name, distance_limit) if comp is None or comp.direct is not False else []
            if near and not (e.bundled or source or private_entry):
                near = published_after(ctx, e.name, near)
                out.counts["typosquat_older_name"] += not near
            if near:
                add("npm-typosquat", f"{e.name} vs {', '.join(near[:3])}", {"popular": near})
            if e.install_script:
                add("npm-install-script", f"{e.name}@{e.version}", {})
            if e.bundled:
                out.counts["integrity_bundled"] += 1
                continue
            if source:
                add("npm-non-registry-source", f"{e.name} from {source}", {"source_host": source})
                out.counts["integrity_skipped_source"] += 1
                continue
            local = fetch.parse_sri(e.integrity)
            if not local:
                out.counts["integrity_no_hash"] += 1
                continue
            if set(local) == {"sha1"}:
                weak.append(e.name)
            if private_entry:
                out.counts["integrity_skipped_private"] += 1
                continue
            try:
                ref = archive_ref(ctx, e.name, e.version)
            except fetch.FetchError:
                out.counts["integrity_not_checked"] += 1
                continue
            verdict, alg = fetch.compare(local, ref.hashes)
            out.counts[f"integrity_{verdict}"] += 1
            if verdict == "mismatch":
                add("npm-integrity-mismatch", f"{e.name}@{e.version} ({alg})", {"algorithm": alg})
        if weak:
            more = f" and {len(weak) - WEAK_LISTED} more" if len(weak) > WEAK_LISTED else ""
            detail = f"{len(weak)} entries: {', '.join(weak[:WEAK_LISTED])}{more}"
            out.signals.append(
                _signal(ctx, "npm-weak-integrity", lock.path, None, detail, None, {"packages": weak})
            )
    if out.counts["integrity_not_checked"]:
        out.notes.append(
            f"integrity not checked for {out.counts['integrity_not_checked']} entries: registry query failed"
        )
    if out.counts["typosquat_older_name"]:
        out.notes.append(
            f"{out.counts['typosquat_older_name']} lookalike names not flagged: "
            "published before the popular names they resemble"
        )
    return out


def published_after(ctx: Ctx, name: str, near: list[str]) -> list[str]:
    """Keep the popular names published before name; a name cannot copy a later one, unknown dates keep it."""
    mine = registry.created(ctx, name)
    if mine is None:
        return near
    return [p for p in near if (theirs := registry.created(ctx, p)) is None or theirs < mine]


def _foreign_source(e: inventory.Entry, registries: tuple[str, ...]) -> str | None:
    """Return the host (or spec) an entry comes from when it is not a configured registry, else None."""
    if e.version.startswith(("file:", "git", "http", "github:", "link:")):
        return e.version.split("#", 1)[0]
    if e.resolved and not e.resolved.startswith(registries):
        return re.sub(r"^[a-z+]+://([^/@]*@)?", "", e.resolved).split("/", 1)[0]
    return None


COUNTS = (
    "integrity_match",
    "integrity_mismatch",
    "integrity_weak",
    "integrity_none",
    "integrity_not_checked",
    "integrity_no_hash",
    "integrity_bundled",
    "integrity_skipped_source",
    "integrity_skipped_private",
    "typosquat_older_name",
)
