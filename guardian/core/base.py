"""PackageType: the plugin interface and its generic behaviour (DESIGN.md section 6)."""

from fnmatch import fnmatch
from typing import TYPE_CHECKING, ClassVar, Literal

from guardian.core import identity
from guardian.core.models import (
    ArchiveRef,
    Component,
    PluginInventory,
    PluginSignals,
    Reachability,
    Secret,
    Signal,
)

if TYPE_CHECKING:
    from guardian.core.context import Ctx

FileKind = Literal["manifest", "lockfile"]
BuildTarget = Literal["ci", "container"]


class PackageType:
    """Base for every ecosystem plugin; each hook here is the fallback a plugin may override."""

    name: ClassVar[str] = ""
    purl_types: ClassVar[tuple[str, ...]] = ()
    manifests: ClassVar[tuple[str, ...]] = ()
    lockfiles: ClassVar[tuple[str, ...]] = ()
    priority: ClassVar[int] = 0

    def kind_of(self, rel_path: str) -> FileKind | None:
        """Return manifest or lockfile when the file name matches a declared pattern, else None."""
        base = rel_path.rsplit("/", 1)[-1]
        if any(fnmatch(base, p) for p in self.lockfiles):
            return "lockfile"
        if any(fnmatch(base, p) for p in self.manifests):
            return "manifest"
        return None

    def inventory(self, ctx: "Ctx", components: list[Component]) -> PluginInventory:
        """Refine Syft's components of this plugin's purl types; generic: unchanged, no edges or gaps."""
        return PluginInventory(components=components)

    def signals(self, ctx: "Ctx", components: list[Component]) -> PluginSignals:
        """Package signals (typosquat, install scripts, integrity); generic: none."""
        return PluginSignals()

    def build_file_signals(self, ctx: "Ctx", path: str, text: str, target: BuildTarget) -> list[Signal]:
        """Install-command signals in one Dockerfile or CI workflow; generic: none."""
        return []

    def leaks(self, ctx: "Ctx", paths: list[str]) -> list[Secret]:
        """Credentials in this ecosystem's config files at HEAD (kind secret); generic: none."""
        return []

    def archive_ref(self, ctx: "Ctx", name: str, version: str) -> ArchiveRef | None:
        """Registry archive URL and published hashes for name@version; generic: None (fetch not available)."""
        return None

    def reachability(self, ctx: "Ctx", components: list[Component]) -> dict[str, Reachability]:
        """Source-search level per purl; generic: empty, so every finding keeps the prior."""
        return {}

    def norm_name(self, name: str) -> str:
        """Normalise a package name; generic: lowercase."""
        return identity.generic_norm_name(name)

    def version_key(self, version: str) -> tuple[tuple[int, int | str], ...]:
        """Sort key for versions; generic: numeric parts (heuristic)."""
        return identity.generic_version_key(version)
