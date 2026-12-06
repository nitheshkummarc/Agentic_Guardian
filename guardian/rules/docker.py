"""Dockerfile signals: base image on latest or no tag, remote script piped to a shell."""

import re

from guardian.rules.files import Hit, is_dockerfile

FROM_LINE = re.compile(r"(?i)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?")
PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(sh|bash|zsh|dash|ash)\b")


def _untagged(image: str, stages: set[str]) -> bool:
    """Return whether a FROM image has no tag or latest; skip stages, scratch, digests, variables."""
    if image.lower() in stages or image == "scratch" or "$" in image or "@" in image:
        return False
    name = image.split("@", 1)[0].rsplit("/", 1)[-1]
    return ":" not in name or name.split(":", 1)[1] == "latest"


def hits(path: str, text: str) -> list[Hit]:
    """Return the Dockerfile signals in text; details name the image or the tools, never the whole line."""
    if not is_dockerfile(path):
        return []
    out: list[Hit] = []
    stages: set[str] = set()
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        if m := FROM_LINE.match(line):
            if _untagged(m.group(1), stages):
                out.append(Hit("docker-latest-tag", path, n, f"FROM {m.group(1)}"))
            if m.group(2):
                stages.add(m.group(2).lower())
        if p := PIPE_SHELL.search(line):
            out.append(Hit("docker-curl-pipe-shell", path, n, f"{p.group(1)} | {p.group(2)}"))
    return out
