"""Inspector and Reviewer tasks: package archives fetched by code into raw/fetched/, never by an agent."""

import re
from typing import Any

from guardian.agents import knowledge, recorder
from guardian.agents.harness import Env, Task
from guardian.core import evidence, fetch, identity, safety
from guardian.core.base import PackageType
from guardian.core.models import Plan, Priority, Signal
from guardian.core.pipeline import safe

CHANGELOG = re.compile(r"^(changelog|history|changes|releases)(\.[a-z]+)?$", re.I)
CHANGELOG_LINES = 400


def package_name(purl: str) -> tuple[str, str | None]:
    """Return (namespace/name, version) of a purl, as the registry spells the name."""
    p = identity.parse_purl(purl)
    return (f"{p.namespace}/{p.name}" if p.namespace else p.name), p.version


def fetch_archive(env: Env, plugin: PackageType, name: str, version: str) -> tuple[str | None, str]:
    """Fetch name@version via the plugin's archive_ref into raw/fetched/; return (evidence id, note)."""
    ctx = env.ctx
    ref, err = safe(plugin.name, "archive_ref", plugin.archive_ref, ctx, name, version, default=None)
    if ref is None:
        why = err.error if err else "this package type has no registry archive"
        return None, f"{name}@{version} not fetched: {why}"
    try:
        cached = fetch.download(
            ref, cache=ctx.fetch_root, http_cfg=ctx.config["http"], transport=ctx.transport
        )
    except fetch.FetchError as e:
        return None, f"{name}@{version} not fetched: {e}"
    rel = fetch.fetched(name, version)
    with recorder.LOCK:
        dest = ctx.run.raw_path(rel)
        if not dest.is_file():
            ctx.run.write_raw(rel, cached.read_bytes())
        eid = ctx.evidence.add(
            "package_archive",
            f"raw/{rel}",
            {"name": name, "version": version, "url": ref.url, "sha256": evidence.sha256(dest)},
        )
    return eid, f"fetched {name}@{version}"


def changelog(env: Env, name: str, version: str) -> tuple[str | None, str | None]:
    """Store the archive's top-level changelog (first 400 lines) as package text; (evidence id, text)."""
    path = env.ctx.run.raw_path(fetch.fetched(name, version))
    try:
        found = sorted(p for p in safety.members(path) if "/" not in p and CHANGELOG.match(p))
        if not found:
            return None, None
        lines = safety.read_member(path, found[0]).decode("utf-8", errors="replace").splitlines()
    except safety.SafetyError:
        return None, None
    text = "\n".join(f"{n}: {line}" for n, line in enumerate(lines[:CHANGELOG_LINES], 1))
    with recorder.LOCK:
        eid = env.ctx.evidence.add(
            "package_file",
            f"fetched:{name}@{version}/{found[0]}#L1-{min(len(lines), CHANGELOG_LINES)}",
            # A changelog is the package's own text: never evidence of safety (R7).
            {"text": text, "numbered": True, "self_description": True},
        )
    return eid, text


def inspection_task(env: Env, p: Priority, signals: list[Signal]) -> tuple[Task, str | None, str | None]:
    """Fetch the flagged version and its base (D75); return the task, the base version and why it has none."""
    purl = str(signals[0].purl)
    name, version = package_name(purl)
    plugin = knowledge.owner(env.registry, purl)
    ids = {e for s in signals for e in s.evidence} | {e for f in p.factors for e in f.evidence}
    notes: list[str] = []
    base: str | None = None
    base_note: str | None = "no version in the purl"
    if plugin is not None and version:
        eid, note = fetch_archive(env, plugin, name, version)
        ids |= {eid} if eid else set()
        notes.append(note)
        none: tuple[str | None, str] = (None, "")
        (base, base_note), err = safe(
            plugin.name, "base_version", plugin.base_version, env.ctx, name, version, default=none
        )
        if err:
            base_note = f"no base version: {err.error}"
        if base:
            eid, note = fetch_archive(env, plugin, name, base)
            ids |= {eid} if eid else set()
            notes.append(note)
    inputs: dict[str, Any] = {
        "finding": p.finding,
        "package": name,
        "purl": purl,
        "version": version,
        "base_version": base,
        "base_note": base_note,
        "score": p.score,
        "dev_only": signals[0].dev,
        "rules": [
            {"rule": s.rule, "title": s.title, "detail": s.detail, "file": s.file, "line": s.line}
            for s in signals
        ],
        "fetched": notes,
    }
    return Task(p.finding, purl, inputs, frozenset(ids)), base, base_note


def review_task(env: Env, plan: Plan, scores: dict[str, float]) -> Task:
    """The plan, its edits and the target archive's changelog (or why there is none) for the Reviewer."""
    name, to = str(plan.package), str(plan.to_version)
    purl = f"pkg:{plan.purl_type}/{name}@{to}"
    plugin = knowledge.owner(env.registry, purl)
    ids: set[str] = set()
    log_id, log_text, note = None, None, "no plugin for this package type"
    if plugin is not None:
        eid, note = fetch_archive(env, plugin, name, to)
        if eid:
            ids.add(eid)
            log_id, log_text = changelog(env, name, to)
            note = f"changelog from {name}@{to}" if log_id else f"no changelog file in {name}@{to}"
    if log_id:
        ids.add(log_id)
    inputs: dict[str, Any] = {
        "plan": plan.id,
        "package": name,
        "from_versions": plan.from_versions,
        "to_version": to,
        "major": plan.major,
        "fixes": plan.fixes,
        "highest_score": max((scores.get(t, 0.0) for t in plan.targets), default=0.0),
        "edits": [{"file": e.file, "line": e.line, "old": e.old, "new": e.value} for e in plan.edits],
        "changelog": {"evidence": log_id, "text": log_text, "note": note},
    }
    return Task(plan.id, purl, inputs, frozenset(ids))
