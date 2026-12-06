"""Knowledge pack and tools of the plugin that owns a finding's purl type; empty for no plugin."""

import inspect
from pathlib import Path

from guardian.core import identity
from guardian.core.base import AgentTool, PackageType
from guardian.core.context import Ctx
from guardian.core.pipeline import safe
from guardian.core.plugins import Registry


def owner(registry: Registry, purl: str | None) -> PackageType | None:
    """Return the loaded plugin whose purl_types include the purl's type."""
    try:
        kind = identity.parse_purl(purl or "").type
    except ValueError:
        return None
    return next((p for p in registry.plugins.values() if kind in p.purl_types), None)


def pack(registry: Registry, purl: str | None) -> str:
    """Return the owning plugin's knowledge.md, or "" when there is none."""
    plugin = owner(registry, purl)
    if plugin is None:
        return ""
    path = Path(inspect.getfile(type(plugin))).parent / "knowledge.md"
    return path.read_text(encoding="utf-8") if path.is_file() else ""


def plugin_tools(registry: Registry, ctx: Ctx, purl: str | None) -> list[AgentTool]:
    """Return the owning plugin's agent_tools(); a failing hook gives none (rule 5)."""
    plugin = owner(registry, purl)
    if plugin is None:
        return []
    none: list[AgentTool] = []
    tools, _ = safe(plugin.name, "agent_tools", plugin.agent_tools, ctx, default=none)
    return tools
