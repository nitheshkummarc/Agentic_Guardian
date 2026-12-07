"""Python plugin: requirements, PEP 621, Pipfile inventory; index leaks, imports, pin plans, sandbox."""

from typing import ClassVar

from guardian.core import evidence
from guardian.core.base import AgentTool, FileKind, PackageType, SandboxPlan
from guardian.core.context import Ctx
from guardian.core.models import (
    Component,
    Fix,
    PluginInventory,
    Reachability,
    Relock,
    S1Result,
    S2Result,
    Secret,
)
from guardian.packages.python import agent_tools, detect, inventory, leaks, reachability, remedy
from guardian.packages.python import sandbox as py_sandbox


class Python(PackageType):
    """pip requirements files; pyproject.toml, Pipfile and lockfiles are inventoried, never edited, in v1."""

    name: ClassVar[str] = "python"
    purl_types: ClassVar[tuple[str, ...]] = ("pypi",)
    manifests: ClassVar[tuple[str, ...]] = ("requirements*.txt", "pyproject.toml", "Pipfile", "setup.py")
    lockfiles: ClassVar[tuple[str, ...]] = ("Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock")
    priority: ClassVar[int] = 10
    vendor_dirs: ClassVar[tuple[str, ...]] = detect.INSTALLED

    def kind_of(self, rel_path: str) -> FileKind | None:
        """Route manifests and lockfiles, any .txt in requirements/, never files under vendor_dirs."""
        if self.vendored(rel_path):
            return None
        return super().kind_of(rel_path) or ("manifest" if detect.is_requirements(rel_path) else None)

    def entries(self, ctx: Ctx) -> list[inventory.Entry]:
        """Dependency entries of the manifests s1 routed here; -r includes are followed once."""
        s1 = ctx.run.read_step("s1", S1Result)
        seen: set[str] = set()
        out: list[inventory.Entry] = []
        for m in sorted((m for m in s1.manifests if m.plugin == self.name), key=lambda m: m.path):
            base = m.path.rsplit("/", 1)[-1]
            if detect.is_requirements(m.path):
                out += inventory.requirements(ctx.snapshot, m.path, seen)
            elif base == "pyproject.toml":
                out += inventory.pyproject((ctx.snapshot / m.path).read_text(encoding="utf-8"), m.path)
            elif base == "Pipfile":
                out += inventory.pipfile((ctx.snapshot / m.path).read_text(encoding="utf-8"), m.path)
        return out

    def inventory(self, ctx: Ctx, components: list[Component]) -> PluginInventory:
        """Direct flags and lines on Syft's pins, pins Syft does not read added, unpinned entries as gaps."""
        entries = self.entries(ctx)
        ev = {
            f: ctx.evidence.add("manifest", f"src/{f}", {"sha256": evidence.sha256(ctx.snapshot / f)})
            for f in sorted({e.file for e in entries})
        }
        return inventory.build(entries, components, ev)

    def leaks(self, ctx: Ctx, paths: list[str]) -> list[Secret]:
        """Index URLs with credentials in pip config, requirements, Pipfile, pyproject; not in vendor_dirs."""
        return leaks.leaks(ctx, [p for p in paths if not self.vendored(p)])

    def reachability(self, ctx: Ctx, components: list[Component]) -> dict[str, Reachability]:
        """Import search over the app's own .py files: R1 or unknown."""
        return reachability.reachability(ctx, components)

    def agent_tools(self, ctx: Ctx) -> list[AgentTool]:
        """find_imports and find_call_sites over the app's own .py files."""
        return agent_tools.agent_tools()

    def plan_fix(self, ctx: Ctx, name: str, versions: list[str], to: str) -> Fix:
        """replace_line on == pins in requirements files; manual for every other source."""
        components = ctx.run.read_step("s2", S2Result).components
        return remedy.plan_fix(ctx, self.entries(ctx), components, name, versions, to)

    def refresh_lock(self, ctx: Ctx, changed: list[str]) -> Relock:
        """Pins are the lock: pip config moved aside, index options stripped, no relock."""
        return py_sandbox.refresh_lock(ctx, changed)

    def test_plan(self, ctx: Ctx) -> list[SandboxPlan]:
        """pip install --user per requirements folder from the configured index; pytest when listed."""
        return py_sandbox.test_plans(ctx)

    def norm_name(self, name: str) -> str:
        """PEP 503 name."""
        return inventory.norm(name)

    def version_key(self, version: str) -> tuple[tuple[int, int | str], ...]:
        """PEP 440 order."""
        return remedy.version_key(version)


PLUGIN = Python()
