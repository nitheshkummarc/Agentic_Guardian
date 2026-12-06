"""build_file_signals: npm install where npm ci belongs, in Dockerfiles and CI workflows."""

import re

from guardian.core.base import BuildTarget
from guardian.core.context import Ctx
from guardian.core.models import Signal
from guardian.packages.npm.signals import RULES

INSTALL = re.compile(r"(?:^|[\s;&|(])npm\s+(install|i)\b([^;&|\n]*)")
GLOBAL = re.compile(r"(?:^|\s)(-g|--global|--location[= ]global)\b")


def install_lines(text: str) -> list[tuple[int, str]]:
    """Return (line, command) for each lockfile-ignoring npm install: no package names, not global."""
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for m in INSTALL.finditer(line):
            args = m.group(2)
            positional = [a for a in args.split() if not a.startswith("-") and a != "\\"]
            if not positional and not GLOBAL.search(args):
                out.append((n, f"npm {m.group(1)}"))
    return out


def build_file_signals(ctx: Ctx, path: str, text: str, target: BuildTarget) -> list[Signal]:
    """Return one npm-install-not-ci signal per matching command in a Dockerfile or workflow."""
    meta = RULES["rules"]["npm-install-not-ci"]
    out = []
    for n, command in install_lines(text):
        excerpt = {"rule": "npm-install-not-ci", "file": path, "line": n, "detail": command}
        out.append(
            Signal(
                id="",
                rule="npm-install-not-ci",
                title=meta["title"],
                file=path,
                line=n,
                detail=command,
                target=target,
                pattern=meta["pattern"],
                severity=meta["severity"],
                evidence=[ctx.evidence.add("signal_match", f"src/{path}", excerpt)],
            )
        )
    return out
