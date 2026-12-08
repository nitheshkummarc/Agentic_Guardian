"""npm in the sandbox: .npmrc moved aside, relock with scripts off, npm ci, optional build, offline tests."""

import json
import re
import shutil
from pathlib import Path, PurePosixPath

from guardian.core import sandbox
from guardian.core.base import SandboxPlan
from guardian.core.context import Ctx
from guardian.core.models import Relock

IMAGE = "npm"
SKIP_DIRS = {"node_modules", ".git"}
# npm's default "test" script when none was written.
NO_TEST = 'echo "Error: no test specified" && exit 1'
REGISTRY_LINE = re.compile(r"^\s*(?:@[^:\s]+:)?registry\s*=\s*(\S+)", re.MULTILINE)


def _registry(ctx: Ctx) -> str:
    """Return the configured npm registry URL."""
    return str(ctx.config["registries"][IMAGE])


def _flags(ctx: Ctx) -> tuple[str, ...]:
    """Flags on every npm run: configured registry, no user config, no scripts, no audit or fund calls."""
    return (
        "--registry",
        _registry(ctx),
        "--userconfig",
        "/dev/null",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    )


# Container paths on its tmpfs; the root filesystem is read-only.
ENV = (("HOME", "/tmp"), ("npm_config_cache", "/tmp/.npm"), ("npm_config_update_notifier", "false"))  # noqa: S108


def move_npmrc(root: Path) -> list[str]:
    """Move every .npmrc under root out of the tree; return findings naming each file and registry host."""
    aside = root.parent / f"{root.name}-npmrc"
    found: list[str] = []
    for path in sorted(root.rglob(".npmrc")):
        rel = path.relative_to(root)
        text = path.read_text(encoding="utf-8", errors="replace")
        # Registry URLs only: auth lines are never read into a finding (D8).
        hosts = sorted({m.split("//", 1)[-1].split("/", 1)[0] for m in REGISTRY_LINE.findall(text)})
        found.append(
            f".npmrc moved aside: {rel.as_posix()}" + (f" (registry {', '.join(hosts)})" if hosts else "")
        )
        dest = aside / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(path, dest)
    return found


def _lockfile(root: Path, folder: str) -> str:
    """Return the lockfile npm writes in folder: npm-shrinkwrap.json when present, else package-lock.json."""
    base = PurePosixPath(folder)
    shrink = base / "npm-shrinkwrap.json"
    return (shrink if (root / shrink).is_file() else base / "package-lock.json").as_posix()


def refresh_lock(ctx: Ctx, changed: list[str], box: sandbox.Boxer = sandbox.run_box) -> Relock:
    """Relock each changed package.json folder once in the sandbox (network on, scripts off)."""
    root = ctx.snapshot
    findings = move_npmrc(root)
    folders = sorted(
        {str(PurePosixPath(f).parent) for f in changed if PurePosixPath(f).name == "package.json"}
    )
    argv = ("npm", "install", "--package-lock-only", *_flags(ctx))
    files, logs = [], []
    for folder in folders:
        wd = "" if folder == "." else folder
        where = wd or "repository root"
        r = box(sandbox.Box(IMAGE, argv, network=True, workdir=wd, env=ENV), root, ctx.config["sandbox"])
        logs.append(f"[{folder}] {r.note}\n{r.log}")
        if r.status != "pass":
            return Relock(
                status="not_run" if r.status == "not_run" else "failed",
                flags=list(argv),
                findings=findings,
                note=f"{where}: {r.note}",
                log="\n".join(logs),
            )
        files.append(_lockfile(root, wd))
    return Relock(status="ok", flags=list(argv), files=files, findings=findings, log="\n".join(logs))


def test_plans(ctx: Ctx) -> list[SandboxPlan]:
    """One plan per package.json beside a lockfile: npm ci, build when scripted, npm test when written."""
    root = ctx.snapshot
    move_npmrc(root)
    plans = []
    for lock in sorted(p for name in ("package-lock.json", "npm-shrinkwrap.json") for p in root.rglob(name)):
        rel = lock.relative_to(root)
        if SKIP_DIRS & set(rel.parts[:-1]) or not lock.with_name("package.json").is_file():
            continue
        wd = "" if str(rel.parent) == "." else rel.parent.as_posix()
        scripts = json.loads(lock.with_name("package.json").read_text(encoding="utf-8")).get("scripts") or {}
        test = scripts.get("test")
        doc = json.loads(lock.read_text(encoding="utf-8"))
        with_scripts = sum(bool(v.get("hasInstallScript")) for v in (doc.get("packages") or {}).values())
        plans.append(
            SandboxPlan(
                image=IMAGE,
                workdir=wd,
                env=ENV,
                install=("npm", "ci", *_flags(ctx)),
                build=("npm", "run", "build", "--userconfig", "/dev/null") if scripts.get("build") else None,
                test=("npm", "test", "--userconfig", "/dev/null") if test and test != NO_TEST else None,
                no_test="package.json has no test script" if not test or test == NO_TEST else None,
                warn=f"install scripts declared by {with_scripts} of the packages; installed with scripts off"
                if with_scripts
                else None,
            )
        )
    return plans
