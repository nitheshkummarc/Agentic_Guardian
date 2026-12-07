"""npm agent tools: imports and call sites in the app; files and diffs of fetched package archives."""

import difflib
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from guardian.core import fetch, safety
from guardian.core.base import AgentTool, ToolOut, ToolRefused
from guardian.core.context import Ctx
from guardian.packages.npm import reachability

MAX_LINES = 50
READ_LINES = 200
# A package's prose about itself: never evidence of safety (R7).
PROSE = re.compile(
    r"(^|/)(readme|changelog|history|changes|license|security)[^/]*$|\.(md|markdown|txt)$", re.I
)
# const x = require('p'), import x from 'p', import * as x from 'p', import { a, b as c } from 'p'
BINDINGS = re.compile(
    r"""(?:const|let|var)\s+(\w+)\s*=\s*require\s*\(\s*['"]{pkg}['"]"""
    r"""|import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['"]{pkg}['"]"""
    r"""|(?:const|let|var)\s*\{{([^}}]*)\}}\s*=\s*require\s*\(\s*['"]{pkg}['"]"""
    r"""|import\s*\{{([^}}]*)\}}\s*from\s+['"]{pkg}['"]"""
)


def _package(args: Mapping[str, Any]) -> str:
    """Read the package name argument."""
    name = args.get("package")
    if not isinstance(name, str) or not re.fullmatch(r"(@[\w.-]+/)?[\w.-]+", name):
        raise ToolRefused("package must be an npm package name")
    return name


def find_imports(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """List the app files and lines that require or import the package."""
    name = _package(args)
    sites = reachability.import_sites(ctx.snapshot).get(name, [])
    return ToolOut("\n".join(sites) or "not imported by any app source file", f"imports:{name}")


def find_call_sites(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """List lines that use a name bound to the package's import (x.f(...), f(...)); at most 50 lines."""
    name = _package(args)
    pattern = re.compile(BINDINGS.pattern.format(pkg=re.escape(name)))
    out: list[str] = []
    for rel in reachability.app_files(ctx.snapshot):
        path = ctx.snapshot / rel
        if path.stat().st_size > reachability.MAX_FILE_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        names: set[str] = set()
        for m in pattern.finditer(text):
            for group in m.groups():
                for part in (group or "").split(","):
                    names.add(part.split(":")[-1].split(" as ")[-1].strip())
        names.discard("")
        if not names:
            continue
        use = re.compile(r"\b(" + "|".join(map(re.escape, sorted(names))) + r")\s*(?:\.\s*\w+\s*)?\(")
        for n, line in enumerate(text.splitlines(), 1):
            if use.search(line):
                out.append(f"{rel}:{n}: {line.strip()[:200]}")
                if len(out) >= MAX_LINES:
                    return ToolOut("\n".join(out) + f"\n[stopped at {MAX_LINES} lines]", f"calls:{name}")
    return ToolOut("\n".join(out) or "no call through an imported name found", f"calls:{name}")


def _archive(ctx: Ctx, args: Mapping[str, Any], key: str = "version") -> tuple[str, str, Path]:
    """Return (name, version, raw/fetched copy) for the package and version arguments; only fetched copies."""
    name, version = _package(args), args.get(key)
    if not isinstance(version, str) or not re.fullmatch(r"[\w.+-]{1,64}", version):
        raise ToolRefused(f"{key} must be a version string")
    path = ctx.run.raw_path(fetch.fetched(name, version))
    if not path.is_file():
        raise ToolRefused(f"{name}@{version} was not fetched for this run")
    return name, version, path


def _members(path: Path) -> dict[str, int]:
    """Return {path: size} of a fetched archive; an unreadable archive is a refusal."""
    try:
        return safety.members(path)
    except safety.SafetyError as e:
        raise ToolRefused(str(e)) from e


def _text(path: Path, member: Any) -> list[str]:
    """Return one archive file as lines; binary files are refused."""
    if not isinstance(member, str) or not member:
        raise ToolRefused("path must be a file path inside the package")
    try:
        data = safety.read_member(path, member)
    except safety.SafetyError as e:
        raise ToolRefused(str(e)) from e
    if b"\0" in data:
        raise ToolRefused(f"{member} is a binary file")
    return data.decode("utf-8", errors="replace").splitlines()


def list_package_files(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """List the files and sizes of a fetched package archive (headers only, nothing unpacked or run)."""
    name, version, path = _archive(ctx, args)
    files = _members(path)
    lines = [f"{p} ({size} bytes)" for p, size in list(files.items())[:300]]
    more = f"\n[{len(files) - 300} more files]" if len(files) > 300 else ""
    return ToolOut("\n".join(lines) + more or "no files", f"fetched:{name}@{version}")


def read_package_file(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """Return up to 200 numbered lines of one file in a fetched package archive; prose is self-description."""
    name, version, path = _archive(ctx, args)
    member = args.get("path")
    lines = _text(path, member)
    start = args.get("start_line", 1)
    if isinstance(start, bool) or not isinstance(start, int) or start < 1:
        raise ToolRefused("start_line must be a positive integer")
    part = lines[start - 1 : start - 1 + READ_LINES]
    text = "\n".join(f"{start + i}: {line}" for i, line in enumerate(part)) or "(no lines in that range)"
    ref = f"fetched:{name}@{version}/{member}#L{start}-{start + max(len(part), 1) - 1}"
    return ToolOut(text, ref, bool(PROSE.search(str(member))), numbered=True)


def read_diff(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """Return a unified diff of one file between the base and the inspected version (at most 200 lines)."""
    name, base, old_path = _archive(ctx, args, "base_version")
    _, version, new_path = _archive(ctx, args, "version")
    member = args.get("path")
    if not isinstance(member, str) or not member:
        raise ToolRefused("path must be a file path inside the package")
    old = _text(old_path, member) if member in _members(old_path) else []
    new = _text(new_path, member) if member in _members(new_path) else []
    if not old and not new:
        raise ToolRefused(f"{member} is in neither version")
    diff = list(difflib.unified_diff(old, new, f"{base}/{member}", f"{version}/{member}", lineterm="", n=2))
    cut = f"\n[stopped at {READ_LINES} lines]" if len(diff) > READ_LINES else ""
    return ToolOut(
        "\n".join(diff[:READ_LINES]) + cut or "no change", f"diff:{name}@{base}..{version}/{member}"
    )


def agent_tools() -> list[AgentTool]:
    """Return the npm tools offered to agents next to the generic ones."""
    arg = {"type": "object", "properties": {"package": {"type": "string"}}, "required": ["package"]}
    pkg = {"package": {"type": "string"}, "version": {"type": "string"}}
    return [
        AgentTool(
            "list_package_files",
            "List the files of a package version fetched for this run.",
            {"type": "object", "properties": pkg, "required": ["package", "version"]},
            list_package_files,
        ),
        AgentTool(
            "read_package_file",
            "Read up to 200 numbered lines of a file in a package version fetched for this run.",
            {
                "type": "object",
                "properties": {**pkg, "path": {"type": "string"}, "start_line": {"type": "integer"}},
                "required": ["package", "version", "path"],
            },
            read_package_file,
        ),
        AgentTool(
            "read_diff",
            "Show how one file changed from base_version to version of a package fetched for this run.",
            {
                "type": "object",
                "properties": {**pkg, "base_version": {"type": "string"}, "path": {"type": "string"}},
                "required": ["package", "version", "base_version", "path"],
            },
            read_diff,
        ),
        AgentTool(
            "find_imports",
            "List app files and lines that require or import an npm package.",
            arg,
            find_imports,
        ),
        AgentTool(
            "find_call_sites",
            "List app lines that call a function bound to an npm package import.",
            arg,
            find_call_sites,
        ),
    ]
