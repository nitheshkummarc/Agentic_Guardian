"""Python file routing: requirements files by name or folder; installed copies are not project manifests."""

from fnmatch import fnmatch

INSTALLED = ("site-packages", "dist-packages", "__pypackages__", ".venv", "venv", ".tox", ".nox")


def is_requirements(rel_path: str) -> bool:
    """Return whether rel_path is a pip requirements file: requirements*.txt or any .txt in requirements/."""
    parts = rel_path.split("/")
    return fnmatch(parts[-1], "requirements*.txt") or (
        len(parts) > 1 and parts[-2] == "requirements" and parts[-1].endswith(".txt")
    )
