"""npm plugin: lockfile inventory, signals, .npmrc leaks, archive refs, reachability, plans, sandbox."""

from dataclasses import replace
from typing import ClassVar

from guardian.core import evidence, fetch
from guardian.core.base import AgentTool, BuildTarget, PackageType, SandboxPlan
from guardian.core.context import Ctx
from guardian.core.models import (
    ArchiveRef,
    Component,
    Fix,
    PluginInventory,
    PluginSignals,
    Reachability,
    Relock,
    S1Result,
    Secret,
    Signal,
)
from guardian.packages.npm import (
    agent_tools,
    build_files,
    detect,
    inventory,
    leaks,
    reachability,
    registry,
    remedy,
    signals,
)
from guardian.packages.npm import sandbox as npm_sandbox


def _private(ctx: Ctx, name: str) -> bool:
    """Return whether name's scope maps to its own registry in an .npmrc; it is never queried (D63)."""
    return name.startswith("@") and name.split("/", 1)[0] in signals.private_scopes(ctx)


class Npm(PackageType):
    """npm and package-lock.json projects; yarn and pnpm lockfiles stay with Syft's generic inventory."""

    name: ClassVar[str] = "npm"
    purl_types: ClassVar[tuple[str, ...]] = ("npm",)
    manifests: ClassVar[tuple[str, ...]] = ("package.json",)
    lockfiles: ClassVar[tuple[str, ...]] = ("npm-shrinkwrap.json", "package-lock.json")
    priority: ClassVar[int] = 10
    vendor_dirs: ClassVar[tuple[str, ...]] = detect.INSTALLED

    def locks(self, ctx: Ctx) -> list[inventory.Lock]:
        """Parse the lockfiles s1 routed to this plugin; npm-shrinkwrap.json wins over package-lock.json."""
        s1 = ctx.run.read_step("s1", S1Result)
        routed = sorted(m.path for m in s1.manifests if m.plugin == self.name and m.kind == "lockfile")
        chosen: dict[str, str] = {}
        for rel in routed:
            folder, _, base = rel.rpartition("/")
            if folder not in chosen or base == "npm-shrinkwrap.json":
                chosen[folder] = rel
        return inventory.read_locks(ctx.snapshot, sorted(chosen.values()))

    def inventory(self, ctx: Ctx, components: list[Component]) -> PluginInventory:
        """Add direct, dev, lock lines, bundled origin, edges and gaps from each lockfile."""
        locks = self.locks(ctx)
        ev = {
            lock.path: ctx.evidence.add(
                "lockfile",
                f"src/{lock.path}",
                {"lockfileVersion": lock.version, "sha256": evidence.sha256(ctx.snapshot / lock.path)},
            )
            for lock in locks
        }
        return inventory.build(locks, components, ev)

    def signals(self, ctx: Ctx, components: list[Component]) -> PluginSignals:
        """Typosquat, install scripts, non-registry sources and registry integrity per lockfile entry."""
        return signals.signals(ctx, self.locks(ctx), components, self.archive_ref)

    def build_file_signals(self, ctx: Ctx, path: str, text: str, target: BuildTarget) -> list[Signal]:
        """npm install where npm ci belongs."""
        return build_files.build_file_signals(ctx, path, text, target)

    def leaks(self, ctx: Ctx, paths: list[str]) -> list[Secret]:
        """Literal credentials in .npmrc files."""
        return leaks.leaks(ctx, paths)

    def archive_ref(self, ctx: Ctx, name: str, version: str) -> ArchiveRef:
        """Tarball URL and registry hashes for name@version; private scopes are never queried (D63)."""
        if _private(ctx, name):
            raise fetch.FetchError(f"{name}: private scope, registry not queried")
        return registry.archive_ref(ctx, name, version)

    def base_version(self, ctx: Ctx, name: str, version: str) -> tuple[str | None, str]:
        """The base ref's lockfile version when it differs, else the release before version (D75)."""
        base = ctx.run.root / "base"
        try:
            locks = self.locks(replace(ctx, snapshot=base)) if base.is_dir() else []
        except (OSError, ValueError):  # the base ref may lack a lockfile the target has
            locks = []
        for lock in locks:
            old = lock.entries.get(f"node_modules/{name}")
            if old is not None and old.version != version:
                return old.version, f"version in the base ref ({lock.path})"
        if _private(ctx, name):
            return None, "no base version: private scope, registry not queried"
        try:
            prev = registry.previous_release(ctx, name, version, remedy.version_key)
        except fetch.FetchError as e:
            return None, f"no base version: {e}"
        return (prev, "release published before it") if prev else (None, "no base version: first release")

    def reachability(self, ctx: Ctx, components: list[Component]) -> dict[str, Reachability]:
        """Import search over the app's own source files."""
        top: dict[str, set[str]] = {}
        for lock in self.locks(ctx):
            for e in lock.entries.values():
                if e.key == f"node_modules/{e.name}" and not e.link:
                    top.setdefault(e.name, set()).add(e.version)
        return reachability.reachability(ctx, components, top)

    def plan_fix(self, ctx: Ctx, name: str, versions: list[str], to: str) -> Fix:
        """package.json dependency edits, overrides for transitive copies."""
        return remedy.plan_fix(ctx, self.locks(ctx), name, versions, to)

    def refresh_lock(self, ctx: Ctx, changed: list[str]) -> Relock:
        """npm install --package-lock-only in the sandbox, .npmrc moved aside, scripts off."""
        return npm_sandbox.refresh_lock(ctx, changed)

    def test_plan(self, ctx: Ctx) -> list[SandboxPlan]:
        """npm ci with scripts off, build when scripted, npm test offline when written."""
        return npm_sandbox.test_plans(ctx)

    def version_key(self, version: str) -> tuple[tuple[int, int | str], ...]:
        """Semver order: prereleases below their release."""
        return remedy.version_key(version)

    def agent_tools(self, ctx: Ctx) -> list[AgentTool]:
        """find_imports and find_call_sites over the app's own source files."""
        return agent_tools.agent_tools()


PLUGIN = Npm()
