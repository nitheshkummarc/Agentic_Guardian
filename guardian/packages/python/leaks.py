"""Python leaks: index URLs with credentials in pip config, requirements, Pipfile, pyproject (secret)."""

import re

from guardian.core.context import Ctx
from guardian.core.models import Secret
from guardian.packages.python import detect
from guardian.rules import files

RULE = "pip-index-credentials"
CONFIG_FILES = ("pip.conf", "pip.ini", "Pipfile", "pyproject.toml")
URL = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<user>[^\s/@:'\"]+)(?::(?P<pw>[^\s/@'\"]*))?@(?P<host>[^\s/'\"?#:]+)"
)
ENV_REF = re.compile(r"^\$\{?\w+\}?$")


def wants(path: str) -> bool:
    """Return whether path is a project file that can carry an index URL."""
    return path.rsplit("/", 1)[-1] in CONFIG_FILES or detect.is_requirements(path)


def credential(m: re.Match[str]) -> bool:
    """True when the URL carries a literal password, or a token as the user of an http(s) URL."""
    secret = m["pw"] if m["pw"] is not None else m["user"] if m["scheme"].endswith(("http", "https")) else ""
    return bool(secret) and not ENV_REF.match(secret) and "${" not in secret


def leaks(ctx: Ctx, paths: list[str]) -> list[Secret]:
    """Return one secret per line holding an index URL with credentials; values are read, never stored."""
    out = []
    for path in sorted(p for p in paths if wants(p)):
        text = (ctx.snapshot / path).read_text(encoding="utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            m = next((m for m in URL.finditer(line) if credential(m)), None)
            if m is None:
                continue
            excerpt = {"tool": "python", "rule": RULE, "file": path, "line": n, "host": m["host"]}
            out.append(
                Secret(
                    id="",
                    rule=RULE,
                    tool="python",
                    description=f"package index URL with credentials ({m['host']})",
                    file=path,
                    line=n,
                    commit=None,
                    date=None,
                    at_head=True,
                    test_or_docs=files.is_test_or_docs(path),
                    prefix=None,
                    fingerprint=None,
                    entropy=None,
                    tags=[],
                    evidence=[ctx.evidence.add("secret_match", f"src/{path}", excerpt)],
                )
            )
    return out
