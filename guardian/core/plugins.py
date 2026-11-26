"""Discover plugins in guardian/packages/*, check their contract, route files to them, record load errors."""

import importlib.util
import sys
from collections.abc import Collection
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from guardian.core.base import FileKind, PackageType
from guardian.core.models import PluginError

PACKAGES_DIR = Path(__file__).resolve().parents[1] / "packages"


class RouteConflict(ValueError):
    """Two plugins with the same priority claim one file."""

    def __init__(self, path: str, plugins: list[str], priority: int) -> None:
        """Keep the claiming plugin names for the s1 record."""
        super().__init__(f"{path} claimed by {', '.join(plugins)} at priority {priority}")
        self.plugins = plugins


@dataclass
class Registry:
    """Loaded plugins by name and the plugins that failed to load."""

    plugins: dict[str, PackageType] = field(default_factory=dict)
    errors: list[PluginError] = field(default_factory=list)

    def route(self, rel_path: str) -> tuple[str, FileKind] | None:
        """Return (plugin, kind) for the highest-priority claim on rel_path, None if unclaimed."""
        claims = [(p.priority, n, k) for n, p in self.plugins.items() if (k := p.kind_of(rel_path))]
        if not claims:
            return None
        top = max(c[0] for c in claims)
        best = sorted((n, k) for prio, n, k in claims if prio == top)
        if len(best) > 1:
            raise RouteConflict(rel_path, [n for n, _ in best], top)
        return best[0]


def _contract_error(name: str, plugin: object) -> str | None:
    """Return why plugin breaks the contract (DESIGN.md section 6), or None."""
    if not isinstance(plugin, PackageType):
        return "PLUGIN is not a PackageType"
    if plugin.name != name:
        return f"PLUGIN.name {plugin.name!r} differs from folder {name!r}"
    if not plugin.purl_types or not all(isinstance(t, str) for t in plugin.purl_types):
        return "purl_types must name at least one purl type"
    if not (plugin.manifests or plugin.lockfiles):
        return "manifests or lockfiles must declare at least one file pattern"
    if not isinstance(plugin.priority, int):
        return "priority must be an int"
    return None


def discover(
    root: Path = PACKAGES_DIR, enabled: Collection[str] = ("*",), disabled: Collection[str] = ()
) -> Registry:
    """Load each enabled plugin folder under root; a failure is recorded, never raised (rule 5)."""
    reg = Registry()
    for folder in sorted(p for p in root.iterdir() if (p / "__init__.py").is_file()) if root.is_dir() else []:
        name = folder.name
        if name in disabled or ("*" not in enabled and name not in enabled):
            continue
        module = f"guardian.packages.{name}"
        try:
            sys.modules.pop(module, None)
            spec = importlib.util.spec_from_file_location(
                module, folder / "__init__.py", submodule_search_locations=[str(folder)]
            )
            if spec is None or spec.loader is None:
                raise ImportError("no module spec")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[module] = mod
            spec.loader.exec_module(mod)
            plugin = getattr(mod, "PLUGIN", None)
            if problem := _contract_error(name, plugin):
                raise TypeError(problem)
        except Exception as e:  # noqa: BLE001 - any plugin failure is recorded, not raised
            sys.modules.pop(module, None)
            reg.errors.append(PluginError(plugin=name, hook="load", error=f"{type(e).__name__}: {e}"))
            continue
        reg.plugins[name] = cast(PackageType, plugin)  # _contract_error checked the type
    return reg
