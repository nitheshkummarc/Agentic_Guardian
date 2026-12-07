"""Apply plan Edit kinds (json_set, replace_line) to files under a root, refusing stale or escaping edits."""

import json
import re
from pathlib import Path
from typing import Any

from guardian.core.models import Edit
from guardian.core.workspace import write_atomic


class EditError(ValueError):
    """An edit that cannot apply: file missing, path outside the root, or the file changed since planning."""


def _target(root: Path, rel: str) -> Path:
    """Return root/rel, refusing absolute paths and paths that leave root."""
    base = root.resolve()
    path = (base / rel).resolve()
    if Path(rel).is_absolute() or not path.is_relative_to(base) or path == base:
        raise EditError(f"edit path leaves the project: {rel}")
    if not path.is_file():
        raise EditError(f"edit file missing: {rel}")
    return path


def _indent(text: str) -> str | int | None:
    """Return the first indented line's indent (tab or N spaces); None for a one-line file, else 2."""
    if "\n" not in text.strip():
        return None
    m = re.search(r"^([ \t]+)\S", text, re.MULTILINE)
    if m is None:
        return 2
    return "\t" if m.group(1).startswith("\t") else len(m.group(1))


def json_get(doc: Any, path: list[str]) -> Any:
    """Return the value at path, or None when any key on the way is absent."""
    for key in path:
        if not isinstance(doc, dict) or key not in doc:
            return None
        doc = doc[key]
    return doc


def _json_set(text: str, e: Edit) -> str:
    """Set e.path to e.value; the current value must equal e.old (None: absent); parents are created."""
    doc = json.loads(text)
    if not e.path:
        raise EditError(f"json_set needs a key path: {e.file}")
    current = json_get(doc, e.path)
    if current != e.old:
        raise EditError(f"{e.file} {'/'.join(e.path)} is {current!r}, plan expected {e.old!r}")
    node = doc
    for key in e.path[:-1]:
        nxt = node.setdefault(key, {})
        if not isinstance(nxt, dict):
            raise EditError(f"{e.file} {key} is not an object")
        node = nxt
    node[e.path[-1]] = e.value
    out = json.dumps(doc, indent=_indent(text), ensure_ascii=False)
    return out + "\n" if text.endswith("\n") else out


def _replace_line(text: str, e: Edit) -> str:
    """Replace line e.line when it equals e.old, keeping the file's line endings."""
    lines = text.splitlines(keepends=True)
    if e.line is None or not 1 <= e.line <= len(lines):
        raise EditError(f"{e.file} has no line {e.line}")
    body = lines[e.line - 1]
    stripped = body.rstrip("\r\n")
    if stripped != e.old:
        raise EditError(f"{e.file}:{e.line} changed since the plan")
    lines[e.line - 1] = e.value + body[len(stripped) :]
    return "".join(lines)


APPLY = {"json_set": _json_set, "replace_line": _replace_line}


def apply(root: Path, edits: list[Edit]) -> list[str]:
    """Apply edits in order under root and return the changed files; any refused edit raises EditError."""
    changed: list[str] = []
    for e in edits:
        path = _target(root, e.file)
        text = path.read_bytes().decode("utf-8")
        new = APPLY[e.kind](text, e)
        if new != text:
            write_atomic(path, new.encode("utf-8"))
            if e.file not in changed:
                changed.append(e.file)
    return changed
