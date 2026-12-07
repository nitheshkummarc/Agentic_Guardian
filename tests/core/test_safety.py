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


def _tgz(path: Path, files: dict[str, bytes]) -> Path:
    """Write a gzipped tar holding files at the given member names."""
    import tarfile

    with tarfile.open(path, "w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return path


def test_archive_members_drop_the_top_folder_and_escaping_names(tmp_path: Path) -> None:
    """package/ prefix removed; ../ names dropped; /etc/passwd is only a path inside the archive."""
    tgz = _tgz(
        tmp_path / "a.tgz",
        {
            "package/index.js": b"x",
            "package/lib/a.js": b"yy",
            "package/../../evil.js": b"z",
            "/etc/passwd": b"p",
        },
    )
    assert safety.members(tgz) == {"etc/passwd": 1, "package/index.js": 1, "package/lib/a.js": 2}
    clean = _tgz(tmp_path / "b.tgz", {"package/index.js": b"x", "package/lib/a.js": b"yy"})
    assert safety.members(clean) == {"index.js": 1, "lib/a.js": 2}
    assert safety.read_member(clean, "lib/a.js") == b"yy"
    with pytest.raises(safety.SafetyError, match="not a file"):
        safety.read_member(clean, "../evil.js")


def test_archive_reads_are_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """More than MAX_MEMBERS entries is refused; one file is read up to MAX_FILE_BYTES only."""
    monkeypatch.setattr(safety, "MAX_MEMBERS", 2)
    monkeypatch.setattr(safety, "MAX_FILE_BYTES", 4)
    many = _tgz(tmp_path / "m.tgz", {f"package/{n}.js": b"x" for n in range(3)})
    with pytest.raises(safety.SafetyError, match="more than 2 entries"):
        safety.members(many)
    big = _tgz(tmp_path / "b.tgz", {"package/big.js": b"0123456789"})
    assert safety.read_member(big, "big.js") == b"0123"


def test_an_unreadable_archive_is_a_safety_error(tmp_path: Path) -> None:
    """Bytes that are not a tar archive raise SafetyError, never a tarfile error."""
    bad = tmp_path / "bad.tgz"
    bad.write_bytes(b"not an archive")
    with pytest.raises(safety.SafetyError, match="not a readable archive"):
        safety.members(bad)
    with pytest.raises(safety.SafetyError, match="not a readable archive"):
        safety.read_member(bad, "index.js")
