"""npm agent tools: find_imports and find_call_sites over the app's own source files (read-only)."""

import re
from collections.abc import Mapping
from typing import Any

from guardian.core.base import AgentTool, ToolOut, ToolRefused
from guardian.core.context import Ctx
from guardian.packages.npm import reachability

MAX_LINES = 50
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


def agent_tools() -> list[AgentTool]:
    """Return the npm tools offered to agents next to the generic ones."""
    arg = {"type": "object", "properties": {"package": {"type": "string"}}, "required": ["package"]}
    return [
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
