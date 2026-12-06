"""Made-up ecosystem for the contract tests: reads toy.lock lines name==version (no Syft cataloger)."""

from guardian.core.base import PackageType
from guardian.core.context import Ctx
from guardian.core.models import Component, PluginInventory


class ToyEco(PackageType):
    """A plugin that exists only in this folder; nothing outside it knows the ecosystem."""

    name = "toyeco"
    purl_types = ("toy",)
    manifests = ("toy.json",)
    lockfiles = ("toy.lock",)
    priority = 10

    def inventory(self, ctx: Ctx, components: list[Component]) -> PluginInventory:
        """Add one component per toy.lock line; Syft knows nothing about this format."""
        found = list(components)
        for lock in sorted(ctx.snapshot.rglob("toy.lock")):
            rel = lock.relative_to(ctx.snapshot).as_posix()
            for line in lock.read_text(encoding="utf-8").splitlines():
                name, _, version = line.partition("==")
                if name and version:
                    found.append(
                        Component(
                            purl=f"pkg:toy/{name}@{version}",
                            type="toy",
                            name=name,
                            version=version,
                            locations=[rel],
                            found_by=["toyeco"],
                            evidence=[],
                        )
                    )
        return PluginInventory(components=found)


PLUGIN = ToyEco()
