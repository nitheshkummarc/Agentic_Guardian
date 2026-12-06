"""Workflow signals: third-party action not pinned to a commit SHA, remote script piped to a shell."""

import re

from guardian.rules.docker import PIPE_SHELL
from guardian.rules.files import WORKFLOW, Hit

USES = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([^\s'"#]+)""")
SHA = re.compile(r"[0-9a-f]{40}")
# GitHub's own action owners; their tags are still mutable, but the rule targets third parties (Task 3).
FIRST_PARTY = {"actions", "github"}


def _unpinned(ref: str) -> bool:
    """Return whether a uses: ref is a third-party action not pinned to a full commit SHA."""
    if ref.startswith(("./", "docker://")):
        return False
    if ref.split("/", 1)[0].lower() in FIRST_PARTY:
        return False
    return "@" not in ref or not SHA.fullmatch(ref.rsplit("@", 1)[1])


def hits(path: str, text: str) -> list[Hit]:
    """Return the workflow signals in text; details name the action or the tools, never the whole line."""
    if not WORKFLOW.fullmatch(path):
        return []
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if (m := USES.match(line)) and _unpinned(m.group(1)):
            out.append(Hit("ci-unpinned-action", path, n, m.group(1)))
        if p := PIPE_SHELL.search(line):
            out.append(Hit("ci-curl-pipe-shell", path, n, f"{p.group(1)} | {p.group(2)}"))
    return out
