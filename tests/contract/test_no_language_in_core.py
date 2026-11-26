"""core, steps, rules and agents never import a plugin or use a plugin name as a literal (rule 1)."""

import ast
from pathlib import Path

import pytest

from guardian.core import plugins, workspace

GUARDED = ("core", "steps", "rules", "agents")
# Planned plugin folders (DESIGN.md section 5) count even before they exist.
PLANNED = {"npm", "python"}


def plugin_names() -> set[str]:
    """Return every plugin folder name, present or planned."""
    found = {p.name for p in plugins.PACKAGES_DIR.iterdir() if (p / "__init__.py").is_file()}
    return found | PLANNED


def violations(source: str, names: set[str]) -> list[str]:
    """Return each plugin import or plugin-name string literal in source, with its line."""
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            out += [
                f"{node.lineno}: import {a.name}"
                for a in node.names
                if a.name.startswith("guardian.packages")
            ]
        elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("guardian.packages"):
            out.append(f"{node.lineno}: from {node.module} import ...")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.lower() in names:
            out.append(f"{node.lineno}: literal {node.value!r}")
    return out


def _files() -> list[Path]:
    """Return every Python file in the guarded packages."""
    root = workspace.ROOT / "guardian"
    return sorted(p for d in GUARDED if (root / d).is_dir() for p in (root / d).rglob("*.py"))


@pytest.mark.parametrize("path", _files(), ids=lambda p: p.relative_to(workspace.ROOT).as_posix())
def test_module_names_no_language(path: Path) -> None:
    """The module imports no plugin and holds no plugin name as a string (AST, not text search)."""
    assert violations(path.read_text(encoding="utf-8"), plugin_names()) == []


def test_checker_catches_each_kind() -> None:
    """The checker flags a plugin import, a from-import and a name literal, and ignores words in comments."""
    src = (
        "import guardian.packages.npm\n"
        "from guardian.packages.python import PLUGIN\n"
        "KIND = 'npm'\n"
        "# npm in a comment is fine\n"
        "x = 'go ahead'\n"
    )
    assert [v.split(":")[0] for v in violations(src, {"npm", "python", "go"})] == ["1", "2", "3"]
