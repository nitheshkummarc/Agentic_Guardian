"""npm plan_fix: package.json dependency edits and overrides for transitive copies, one plan per package."""

import json
import re

from guardian.core import identity
from guardian.core.context import Ctx
from guardian.core.models import Edit, Fix
from guardian.packages.npm.inventory import ROOT_DEP_FIELDS, Lock

# A registry version spec this plan may rewrite: exact, ^ or ~ (ranges, tags, git and file specs are manual).
SPEC = re.compile(r"(?P<prefix>[\^~]?)\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]*)?")
OVERRIDES_NOTE = "overrides need npm 8.3 or later; the sandbox relock uses the pinned image's npm"
SEMVER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.\-]+))?(?:\+[0-9A-Za-z.\-]+)?")


def version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Semver 2.0.0 order: a prerelease sorts below its release (B-057); non-semver falls back to generic."""
    m = SEMVER.fullmatch(version.strip())
    if m is None:
        return identity.generic_version_key(version)
    key: list[tuple[int, int | str]] = [(0, int(m[1])), (0, int(m[2])), (0, int(m[3]))]
    if m[4] is None:
        return (*key, (0, 1))
    # Numeric identifiers sort below alphanumeric ones (semver section 11).
    pre = [(0, int(x)) if x.isdigit() else (1, x) for x in m[4].split(".")]
    return (*key, (0, 0), *pre)


def plan_fix(ctx: Ctx, locks: list[Lock], name: str, versions: list[str], to: str) -> Fix:
    """Edit each package.json whose lockfile installs name at a listed version; else a manual reason."""
    edits: list[Edit] = []
    notes: list[str] = []
    for lock in locks:
        hits = [e for e in lock.entries.values() if e.name == name and not e.link and e.version in versions]
        if not hits:
            continue
        if lock.manifest is None:
            return Fix(manual=f"{lock.path} has no package.json beside it")
        doc = json.loads((ctx.snapshot / lock.manifest).read_text(encoding="utf-8"))
        direct = False
        top_hit = any(e.key == f"node_modules/{name}" for e in hits)
        for field in ROOT_DEP_FIELDS:
            spec = (doc.get(field) or {}).get(name)
            if spec is None:
                continue
            direct = True
            if not top_hit:  # B-054: a safe direct copy keeps its spec; nested copies follow it
                continue
            m = SPEC.fullmatch(spec) if isinstance(spec, str) else None
            if m is None:
                return Fix(
                    manual=f"{lock.manifest} {field}.{name} is {spec!r}, not a registry version v1 edits"
                )
            value = m["prefix"] + to
            if value != spec:
                edits.append(
                    Edit(file=lock.manifest, kind="json_set", path=[field, name], old=spec, value=value)
                )
        nested = [e for e in hits if e.key != f"node_modules/{name}"]
        if direct and not nested:
            continue
        current = (doc.get("overrides") or {}).get(name)
        if current is not None and not isinstance(current, str):
            return Fix(manual=f"{lock.manifest} overrides.{name} is a nested override; v1 does not merge it")
        # "$name" follows the direct spec; npm refuses a differing literal (EOVERRIDE).
        value = f"${name}" if direct else to
        if value != current:
            edits.append(
                Edit(file=lock.manifest, kind="json_set", path=["overrides", name], old=current, value=value)
            )
            notes.append(OVERRIDES_NOTE)
    if not edits:
        return Fix(
            manual=f"{name} at {', '.join(versions)} is in no package-lock.json or npm-shrinkwrap.json"
        )
    return Fix(edits=edits, notes=sorted(set(notes)))
