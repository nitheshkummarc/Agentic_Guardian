"""Workspace paths: the project root and the .cache/ folders every module writes under (D54)."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def cache_dir(*parts: str) -> Path:
    """Return ROOT/.cache/<parts>, creating it if missing."""
    path = ROOT.joinpath(".cache", *parts)
    path.mkdir(parents=True, exist_ok=True)
    return path
