"""Generic read-only agent tools: read_file, search_repo, get_path, get_evidence (R3, R4)."""

import json
from collections.abc import Collection, Mapping
from pathlib import PurePosixPath
from typing import Any

from guardian.agents import guards
from guardian.core import report
from guardian.core.base import AgentTool, ToolOut
from guardian.core.context import Ctx
from guardian.core.models import S2Result

MAX_LINES = 200
MAX_HITS = 50
SEARCH_MAX_BYTES = 1 << 20


def _int(args: Mapping[str, Any], key: str, default: int) -> int:
    """Read a positive integer argument; Refused for anything else."""
    value = args.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise guards.Refused(f"{key} must be a positive integer")
    return value


def read_file(ctx: Ctx, args: Mapping[str, Any], vendor: Collection[str]) -> ToolOut:
    """Return up to 200 numbered lines of a snapshot file; vendor-dir files are package text."""
    path = guards.jail(args.get("path"), ctx.snapshot)
    start = _int(args, "start_line", 1)
    end = min(_int(args, "end_line", start + MAX_LINES - 1), start + MAX_LINES - 1)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()[start - 1 : end]
    rel = path.relative_to(ctx.snapshot.resolve()).as_posix()
    text = "\n".join(f"{start + i}: {line}" for i, line in enumerate(lines)) or "(no lines in that range)"
    last = start + max(len(lines), 1) - 1
    own = bool(set(vendor) & set(PurePosixPath(rel).parts))
    return ToolOut(text, f"src/{rel}#L{start}-{last}", own, numbered=True)


def search_repo(ctx: Ctx, args: Mapping[str, Any], vendor: Collection[str]) -> ToolOut:
    """Find a literal string in the app's text files (not .git or vendor dirs); at most 50 lines."""
    needle = args.get("text")
    if not isinstance(needle, str) or not 2 <= len(needle) <= 100:
        raise guards.Refused("text must be a literal string of 2 to 100 characters")
    root = ctx.snapshot.resolve()
    skip = {".git", *vendor}
    hits: list[str] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if skip & set(rel.parts) or path.is_symlink() or not path.is_file():
            continue
        if path.stat().st_size > SEARCH_MAX_BYTES:
            continue
        data = path.read_bytes()
        if b"\0" in data:
            continue
        for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            if needle in line:
                hits.append(f"{rel.as_posix()}:{n}: {line.strip()[:200]}")
                if len(hits) >= MAX_HITS:
                    return ToolOut("\n".join(hits) + f"\n[stopped at {MAX_HITS} lines]", f"search:{needle}")
    return ToolOut("\n".join(hits) or "no match", f"search:{needle}")


def get_path(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """Return the shortest dependency path from a root to the package (purl) in this run's inventory."""
    purl = args.get("purl")
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        raise guards.Refused("purl must be a package URL (pkg:...)")
    s2 = ctx.run.read_step("s2", S2Result)
    route = report.paths([c.purl for c in s2.components], s2.edges).get(purl)
    return ToolOut(" -> ".join(route) if route else "package not in the inventory", f"path:{purl}")


def generic(allowed_evidence: Collection[str], vendor: Collection[str]) -> list[AgentTool]:
    """Return the generic tools; get_evidence reads only the evidence this call may cite."""

    def get_evidence(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
        """Return one evidence record this finding owns."""
        eid = args.get("id")
        if not isinstance(eid, str) or eid not in allowed_evidence:
            raise guards.Refused("id must be an evidence id given in the task or returned by a tool")
        rec = ctx.evidence.get(eid)
        return ToolOut(json.dumps({k: rec[k] for k in ("kind", "ref", "data")}, sort_keys=True), None)

    path_arg = {"type": "string", "description": "path relative to the repository root"}
    return [
        AgentTool(
            "read_file",
            "Read up to 200 numbered lines of a repository file.",
            {
                "type": "object",
                "properties": {
                    "path": path_arg,
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["path"],
            },
            lambda ctx, args: read_file(ctx, args, vendor),
        ),
        AgentTool(
            "search_repo",
            "Find lines containing a literal string in the app's own files.",
            {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]},
            lambda ctx, args: search_repo(ctx, args, vendor),
        ),
        AgentTool(
            "get_path",
            "Show the dependency path from the app to a package.",
            {"type": "object", "properties": {"purl": {"type": "string"}}, "required": ["purl"]},
            get_path,
        ),
        AgentTool(
            "get_evidence",
            "Read one evidence record by id (E0001).",
            {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
            get_evidence,
        ),
    ]
