"""Tests for core/safety.py: git URL allow-list, safe unzip with caps, consent record."""

import io
import zipfile
from pathlib import Path

import pytest

from guardian.core import safety

ALLOW = ["github.com"]


@pytest.mark.parametrize(
    "url",
    ["https://github.com/owner/repo", "https://github.com/owner/repo.git", "https://github.com/o-1/r_2.x"],
)
def test_allowed_git_urls(url: str) -> None:
    """https URLs on an allowed host with an owner/repo path pass."""
    assert safety.check_git_url(url, ALLOW) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/owner/repo",
        "git@github.com:owner/repo.git",
        "ssh://github.com/owner/repo",
        "file:///etc/passwd",
        "https://evil.example/owner/repo",
        "https://github.com.evil.example/owner/repo",
        "https://user:pass@github.com/owner/repo",
        "https://github.com/owner/repo/../../x",
        "https://github.com/owner",
        "https://github.com:22/owner/repo",
        "https://github.com/-upload-pack=x/repo",
    ],
)
def test_refused_git_urls(url: str) -> None:
    """Other schemes, hosts, credentials, ports, traversal and option-like paths are refused."""
    with pytest.raises(safety.SafetyError):
        safety.check_git_url(url, ALLOW)


def _zip(members: dict[str, bytes]) -> bytes:
    """Return a zip archive with the given members."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def test_safe_unzip_extracts(tmp_path: Path) -> None:
    """Ordinary members are extracted under dest."""
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({"app/package.json": b"{}", "README.md": b"r"}))
    safety.safe_unzip(archive, tmp_path / "out", max_bytes=1000, max_files=10)
    assert (tmp_path / "out" / "app" / "package.json").read_bytes() == b"{}"


@pytest.mark.parametrize("name", ["../evil.txt", "/abs.txt", "C:/win.txt", "a/../../evil.txt"])
def test_safe_unzip_refuses_escaping_names(tmp_path: Path, name: str) -> None:
    """A member whose path leaves dest is refused and nothing is written outside dest."""
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({name: b"x"}))
    with pytest.raises(safety.SafetyError):
        safety.safe_unzip(archive, tmp_path / "out", max_bytes=1000, max_files=10)
    assert not (tmp_path / "evil.txt").exists()


def test_safe_unzip_size_cap(tmp_path: Path) -> None:
    """Uncompressed size over the cap is refused (zip bomb guard)."""
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({"big.bin": b"0" * 5000}))
    with pytest.raises(safety.SafetyError, match="size"):
        safety.safe_unzip(archive, tmp_path / "out", max_bytes=1000, max_files=10)


def test_safe_unzip_file_count_cap(tmp_path: Path) -> None:
    """More members than the cap are refused."""
    archive = tmp_path / "a.zip"
    archive.write_bytes(_zip({f"f{i}.txt": b"x" for i in range(5)}))
    with pytest.raises(safety.SafetyError, match="files"):
        safety.safe_unzip(archive, tmp_path / "out", max_bytes=1000, max_files=3)


def test_consent_requires_a_name() -> None:
    """Consent without a name is refused; with a name it records who, when and what."""
    with pytest.raises(safety.SafetyError):
        safety.consent("  ", "https://github.com/o/r")
    c = safety.consent("Ana", "https://github.com/o/r")
    assert c.by == "Ana" and c.target == "https://github.com/o/r" and c.at.tzinfo is not None
