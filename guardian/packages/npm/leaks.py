"""npm leaks: credentials written into .npmrc files at HEAD (kind secret); the value is never kept."""

import re

from guardian.core.context import Ctx
from guardian.core.models import Secret
from guardian.packages.npm.signals import RULES
from guardian.rules import files

RULE = "npmrc-auth-token"
PAIR = re.compile(r"^\s*(?:(//[^\s=]*?):)?([\w-]+)\s*=\s*(.*?)\s*$")
ENV_REF = re.compile(r"^\$\{[^}]+\}$")


def is_npmrc(path: str) -> bool:
    """Return whether path is an .npmrc outside installed packages."""
    return path.rsplit("/", 1)[-1] == ".npmrc" and "node_modules/" not in path


def leaks(ctx: Ctx, paths: list[str]) -> list[Secret]:
    """Return one secret per credential line in each .npmrc among paths; values are read, never stored."""
    keys = set(RULES["leaks"]["keys"])
    out = []
    for path in sorted(p for p in paths if is_npmrc(p)):
        text = (ctx.snapshot / path).read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            m = PAIR.match(line)
            if not m or line.lstrip().startswith(("#", ";")) or m.group(2) not in keys:
                continue
            value = m.group(3).strip("'\"")
            if not value or ENV_REF.fullmatch(value):
                continue
            prefix = "npm_" if value.startswith("npm_") else None
            excerpt = {"tool": "npm", "rule": RULE, "file": path, "line": n, "key": m.group(2)}
            out.append(
                Secret(
                    id="",
                    rule=RULE,
                    tool="npm",
                    description=f".npmrc {m.group(2)} with a literal value",
                    file=path,
                    line=n,
                    commit=None,
                    date=None,
                    at_head=True,
                    test_or_docs=files.is_test_or_docs(path),
                    prefix=prefix,
                    fingerprint=None,
                    entropy=None,
                    tags=[],
                    evidence=[ctx.evidence.add("secret_match", f"src/{path}", excerpt)],
                )
            )
    return out
