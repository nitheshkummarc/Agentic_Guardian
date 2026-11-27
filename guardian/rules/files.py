"""Leak rules by file: committed .env and key files; secret-named literals in Dockerfiles and workflows."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

ENV_FILE = re.compile(r"\.env(\.[\w-]+)?")
ENV_TEMPLATES = {".example", ".sample", ".template", ".dist", ".defaults"}
KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}
KEY_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
SECRET_NAME = re.compile(
    r"(?i)(passw(or)?d|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)"
)
DOCKER_LINE = re.compile(r"(?i)^\s*(ARG|ENV)\s+(.+)$")
YAML_PAIR = re.compile(r"^\s*([A-Za-z_][\w-]*)\s*:\s*(.*?)\s*$")
WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
TEST_DIRS = {
    "test",
    "tests",
    "spec",
    "specs",
    "__tests__",
    "testdata",
    "fixtures",
    "doc",
    "docs",
    "example",
    "examples",
}
TEST_FILE = re.compile(r"test_.*|.*[_.]test\.\w+|.*\.spec\.\w+|.*\.(md|rst)")


@dataclass(frozen=True)
class Hit:
    """One file-rule finding: rule id, file, line (None for a whole file), what matched by name, at HEAD."""

    rule: str
    file: str
    line: int | None
    detail: str
    at_head: bool = True


def _file_rule(path: str) -> str | None:
    """Return env-file or key-file when the path's name is one, else None."""
    p = PurePosixPath(path)
    if ENV_FILE.fullmatch(p.name) and p.suffix not in ENV_TEMPLATES:
        return "env-file"
    if p.name in KEY_NAMES or p.suffix in KEY_SUFFIXES:
        return "key-file"
    return None


def file_hits(head: Iterable[str], history: Iterable[str]) -> list[Hit]:
    """Flag committed env and private-key files by name, at HEAD or only in history."""
    at_head = set(head)
    hits = []
    for path in sorted(at_head | set(history)):
        rule = _file_rule(path)
        if rule:
            hits.append(Hit(rule, path, None, f"{rule.replace('-', ' ')} committed", path in at_head))
    return hits


def _literal(value: str) -> bool:
    """Return whether value is a literal (not empty, not a variable or a CI expression)."""
    value = value.strip().strip("\"'")
    return bool(value) and not value.startswith("$") and "${{" not in value


def _docker_hit(path: str, n: int, line: str) -> Hit | None:
    """Return a hit for an ARG or ENV line that sets a secret-named variable to a literal."""
    m = DOCKER_LINE.match(line)
    if not m:
        return None
    instr, rest = m.group(1).upper(), m.group(2).strip()
    pairs = [p.split("=", 1) for p in rest.split()] if "=" in rest.split()[0] else [rest.split(None, 1)]
    for pair in pairs:
        if len(pair) == 2 and SECRET_NAME.search(pair[0]) and _literal(pair[1]):
            return Hit("dockerfile-secret", path, n, f"{instr} {pair[0]}")
    return None


def _workflow_hit(path: str, n: int, line: str) -> Hit | None:
    """Return a hit for a workflow key with a secret-like name set to a literal value."""
    m = YAML_PAIR.match(line)
    if not m or m.group(1) == "secrets" or not SECRET_NAME.search(m.group(1)):
        return None
    value = m.group(2)
    if value[:1] in ("|", ">") or not _literal(value):
        return None
    return Hit("workflow-secret", path, n, m.group(1))


def _is_dockerfile(path: str) -> bool:
    """Return whether path names a Dockerfile."""
    name = PurePosixPath(path).name
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.lower().endswith(".dockerfile")


def wants_content(path: str) -> bool:
    """Return whether content_hits reads this file (a Dockerfile or a workflow)."""
    return _is_dockerfile(path) or bool(WORKFLOW.fullmatch(path))


def content_hits(path: str, text: str) -> list[Hit]:
    """Flag secret-named literals in a Dockerfile (ARG, ENV) or a workflow file; no value is kept."""
    if not wants_content(path):
        return []
    check = _docker_hit if _is_dockerfile(path) else _workflow_hit
    hits = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.lstrip().startswith("#") and (hit := check(path, n, line)):
            hits.append(hit)
    return hits


def is_test_or_docs(path: str) -> bool:
    """Return whether path is in a test, example or docs folder, or is a test or Markdown file."""
    p = PurePosixPath(path)
    return bool(TEST_DIRS & {part.lower() for part in p.parts[:-1]}) or bool(TEST_FILE.fullmatch(p.name))
