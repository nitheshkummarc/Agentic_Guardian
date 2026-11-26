"""PackageType: the plugin interface and its generic behaviour (DESIGN.md section 6)."""

from fnmatch import fnmatch
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from guardian.core import identity

if TYPE_CHECKING:
    from guardian.core.context import Ctx

FileKind = Literal["manifest", "lockfile"]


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

    def inventory(self, ctx: "Ctx", components: list[Any]) -> list[Any]:
        """Refine Syft's components of this plugin's purl types; generic: unchanged."""
        return components

    def norm_name(self, name: str) -> str:
        """Normalise a package name; generic: lowercase."""
        return identity.generic_norm_name(name)

    def version_key(self, version: str) -> tuple[tuple[int, int | str], ...]:
        """Sort key for versions; generic: numeric parts (heuristic)."""
        return identity.generic_version_key(version)
