"""Python plan_fix: == pins in requirements files are rewritten; any other source is manual (Task 4)."""

import re

from guardian.core import identity
from guardian.core.context import Ctx
from guardian.core.models import Component, Edit, Fix
from guardian.packages.python.inventory import UNPINNED, Entry, norm

V1_FORMAT = "format not supported in v1"
TRANSITIVE = "transitive dependency not pinned in requirements"
NOT_PINNED = "requirements entry not pinned with =="
HASHED = "pinned with --hash: the new version's hashes are not written in v1"
# Files whose pins v1 inventories but never edits.
V1_FILES = ("pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock", "setup.py")
VERSION = re.compile(
    r"""^\s*v?(?:(?P<epoch>\d+)!)?(?P<release>\d+(?:\.\d+)*)
    (?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>\d+)?)?
    (?:-(?P<post_n1>\d+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?)?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>\d+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$""",
    re.VERBOSE | re.IGNORECASE,
)
PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}


def version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """PEP 440 order; the first part is (epoch, major), which s5 reads as the major. Others: generic."""
    m = VERSION.match(version)
    if m is None:
        return identity.generic_version_key(version)
    release = [int(x) for x in m["release"].split(".")]
    rest = release[1:]
    while rest and rest[-1] == 0:
        rest.pop()
    # (-1, 0) ends the release: 1.2 sorts below 1.2.1 and 1.2.post1.
    key: list[tuple[int, int | str]] = [(int(m["epoch"] or 0), release[0]), *((0, n) for n in rest), (-1, 0)]
    post = m["post_n1"] or (m["post_n2"] or "0" if m["post_l"] else None)
    if m["pre_l"]:
        key += [(1, PRE_RANK[m["pre_l"].lower()]), (0, int(m["pre_n"] or 0))]
    elif post is None and m["dev_l"]:
        key += [(0, 0), (0, 0)]  # 1.0.dev1 sorts below 1.0a1
    else:
        key += [(2, 0), (0, 0)]
    key.append((1, int(post)) if post is not None else (0, 0))
    key.append((0, int(m["dev_n"] or 0)) if m["dev_l"] else (1, 0))
    for part in re.split(r"[-_.]", m["local"] or ""):
        if part:
            # PEP 440: numeric local segments sort above alphanumeric ones.
            key.append((1, int(part)) if part.isdigit() else (0, part.lower()))
    return tuple(key)


def _edit(ctx: Ctx, e: Entry, to: str) -> Edit:
    """replace_line on the pin's first line: the version after == or === becomes to, the rest is kept."""
    old = (ctx.snapshot / e.file).read_text(encoding="utf-8").splitlines()[e.line - 1]
    pin = re.compile(r"(===?)\s*" + re.escape(e.version or "") + r"(?![\w.+!-])")
    new, n = pin.subn(lambda m: m[1] + to, old, count=1)
    if n != 1:
        raise ValueError(f"{e.file}:{e.line} does not pin {e.name}=={e.version}")
    return Edit(file=e.file, kind="replace_line", line=e.line, old=old, value=new)


def plan_fix(
    ctx: Ctx, entries: list[Entry], components: list[Component], name: str, versions: list[str], to: str
) -> Fix:
    """Rewrite each requirements pin of name at a listed version; else the v1 reason for a manual plan."""
    key = norm(name)
    mine = [e for e in entries if e.name == key]
    hits = [e for e in mine if e.kind == "requirements" and e.version in versions]
    if any(e.hashes for e in hits):
        return Fix(manual=HASHED)
    if hits:
        return Fix(edits=sorted((_edit(ctx, e, to) for e in hits), key=lambda e: (e.file, e.line or 0)))
    v1 = sorted(
        {e.file for e in mine if e.kind != "requirements" and e.version in versions}
        | {
            loc
            for c in components
            if norm(c.name) == key and c.version in versions
            for loc in c.locations
            if loc.rsplit("/", 1)[-1] in V1_FILES
        }
    )
    if v1:
        return Fix(manual=V1_FORMAT, notes=[f"{name} pinned in {', '.join(v1)}"])
    if any(e.kind == "requirements" and e.reason == UNPINNED for e in mine):
        return Fix(manual=NOT_PINNED)
    return Fix(manual=TRANSITIVE)
