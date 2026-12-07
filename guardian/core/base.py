"""PackageType: the plugin interface and its generic behaviour (DESIGN.md section 6)."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, Literal

from guardian.core import edits, identity
from guardian.core.models import (
    ArchiveRef,
    Component,
    Edit,
    Fix,
    PluginInventory,
    PluginSignals,
    Reachability,
    Relock,
    Secret,
    Signal,
)

if TYPE_CHECKING:
    from guardian.core.context import Ctx

FileKind = Literal["manifest", "lockfile"]
BuildTarget = Literal["ci", "container"]


class ToolRefused(Exception):
    """A read-only agent tool refuses its arguments; the harness tells the model and the call goes on."""


@dataclass(frozen=True)
class ToolOut:
    """A tool result: text for the model, the evidence ref it is stored under (None: not stored)."""

    text: str
    ref: str | None
    # Text from inside a package (README, package.json): never evidence of safety (R7).
    self_description: bool = False
    # Lines carry "N: " prefixes the quote check removes.
    numbered: bool = False


@dataclass(frozen=True)
class AgentTool:
    """A read-only tool offered to agents: name, description, JSON schema of its arguments, the function."""

    name: str
    description: str
    parameters: dict[str, Any]
    run: Callable[["Ctx", Mapping[str, Any]], ToolOut]


@dataclass(frozen=True)
class SandboxPlan:
    """What s6 runs for one project: image key in tools.lock, install, optional build and tests, a warning."""

    image: str
    install: tuple[str, ...]
    build: tuple[str, ...] | None
    test: tuple[str, ...] | None
    # Project folder under /work; "" is the root.
    workdir: str = ""
    env: tuple[tuple[str, str], ...] = ()
    # Install passes but needs a caveat (install scripts skipped): the check is warn.
    warn: str | None = None
    # Why test is None, shown on the not_run test check.
    no_test: str | None = None


class PackageType:
    """Base for every ecosystem plugin; each hook here is the fallback a plugin may override."""

    name: ClassVar[str] = ""
    purl_types: ClassVar[tuple[str, ...]] = ()
    manifests: ClassVar[tuple[str, ...]] = ()
    lockfiles: ClassVar[tuple[str, ...]] = ()
    priority: ClassVar[int] = 0
    # Installed third-party package folders: skipped by agent searches; their text is the package's own (R7).
    vendor_dirs: ClassVar[tuple[str, ...]] = ()

    def vendored(self, rel_path: str) -> bool:
        """Return whether rel_path lies inside one of vendor_dirs."""
        return any(part in self.vendor_dirs for part in rel_path.split("/")[:-1])

    def kind_of(self, rel_path: str) -> FileKind | None:
        """Return manifest or lockfile when the file name matches a declared pattern outside vendor_dirs."""
        if self.vendored(rel_path):
            return None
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

    def base_version(self, ctx: "Ctx", name: str, version: str) -> tuple[str | None, str]:
        """Version to diff a flagged package against and where it came from (D75); generic: none."""
        return None, "no base version: this package type cannot name one"

    def reachability(self, ctx: "Ctx", components: list[Component]) -> dict[str, Reachability]:
        """Source-search level per purl; generic: empty, so every finding keeps the prior."""
        return {}

    def agent_tools(self, ctx: "Ctx") -> list[AgentTool]:
        """Ecosystem-aware read-only tools for agents (s5); generic: none."""
        return []

    def plan_fix(self, ctx: "Ctx", name: str, versions: list[str], to: str) -> Fix:
        """Edits moving name from versions to to; generic: manual, no edits for this package type in v1."""
        return Fix(manual=f"no plan_fix for {', '.join(self.purl_types)} packages in v1")

    def apply(self, root: Path, plan_edits: list[Edit]) -> list[str]:
        """Apply plan edits under root and return the changed files; generic: core/edits.py kinds."""
        return edits.apply(root, plan_edits)

    def refresh_lock(self, ctx: "Ctx", changed: list[str]) -> Relock:
        """Relock in ctx.snapshot (the set's throwaway copy) after edits to changed; generic: not_run."""
        return Relock(status="not_run", note=f"no relock for {', '.join(self.purl_types)} packages in v1")

    def test_plan(self, ctx: "Ctx") -> list[SandboxPlan]:
        """s6 commands per project in ctx.snapshot (the applied copy); generic: none, checks not_run."""
        return []

    def norm_name(self, name: str) -> str:
        """Normalise a package name; generic: lowercase."""
        return identity.generic_norm_name(name)

    def version_key(self, version: str) -> tuple[tuple[int, int | str], ...]:
        """Sort key for versions; generic: numeric parts (heuristic)."""
        return identity.generic_version_key(version)
