"""Python agent tools: find_imports and find_call_sites over the app's own .py files (read-only)."""

import re
from collections.abc import Mapping
from typing import Any

from guardian.core.base import AgentTool, ToolOut, ToolRefused
from guardian.core.context import Ctx
from guardian.packages.python import reachability
from guardian.packages.python.inventory import NAME

MAX_LINES = 50


def _package(args: Mapping[str, Any]) -> str:
    """Read the distribution name argument."""
    name = args.get("package")
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ToolRefused("package must be a Python distribution name")
    return name


def find_imports(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """List the app files and lines that import the distribution's module."""
    name = _package(args)
    sites = reachability.sites_for(reachability.import_sites(ctx.snapshot), name)
    return ToolOut("\n".join(sites) or "not imported by any app source file", f"imports:{name}")


def find_call_sites(ctx: Ctx, args: Mapping[str, Any]) -> ToolOut:
    """List lines calling a name bound by importing the distribution (x.f(...), f(...)); max 50 lines."""
    name = _package(args)
    mods = reachability.modules_for(name)
    out: list[str] = []
    for rel in reachability.app_files(ctx.snapshot):
        path = ctx.snapshot / rel
        if path.stat().st_size > reachability.MAX_FILE_BYTES:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        names = {
            b for _, module, bound in reachability.imports(text) if module.lower() in mods for b in bound
        }
        if not names:
            continue
        use = re.compile(r"\b(" + "|".join(map(re.escape, sorted(names))) + r")\s*(?:\.\s*\w+\s*)*\(")
        for n, line in enumerate(text.splitlines(), 1):
            if use.search(line):
                out.append(f"{rel}:{n}: {line.strip()[:200]}")
                if len(out) >= MAX_LINES:
                    return ToolOut("\n".join(out) + f"\n[stopped at {MAX_LINES} lines]", f"calls:{name}")
    return ToolOut("\n".join(out) or "no call through an imported name found", f"calls:{name}")


def agent_tools() -> list[AgentTool]:
    """Return the Python tools offered to agents next to the generic ones."""
    arg = {"type": "object", "properties": {"package": {"type": "string"}}, "required": ["package"]}
    return [
        AgentTool(
            "find_imports", "List app files and lines that import a Python distribution.", arg, find_imports
        ),
        AgentTool(
            "find_call_sites",
            "List app lines that call a function bound by importing a Python distribution.",
            arg,
            find_call_sites,
        ),
    ]
