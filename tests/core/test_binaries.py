"""Tests for core/binaries.py: pinned lock, platform keys, binary lookup and version check."""

from pathlib import Path

import pytest

from guardian.core import binaries

LOCK = """
[tools.demo]
version = "1.2.3"
version_args = ["version"]
checksums = "https://github.com/x/y/releases/download/v1.2.3/sums.txt"

[tools.demo.assets]
windows-amd64 = { url = "https://github.com/x/y/releases/download/v1.2.3/demo.zip", sha256 = "HASH" }
"""


@pytest.mark.parametrize(
    ("system", "machine", "key"),
    [
        ("Windows", "AMD64", "windows-amd64"),
        ("Linux", "x86_64", "linux-amd64"),
        ("Darwin", "arm64", "darwin-arm64"),
        ("Linux", "aarch64", "linux-arm64"),
    ],
)
def test_platform_key(system: str, machine: str, key: str) -> None:
    """OS and CPU names map to the lock file's platform keys."""
    assert binaries.platform_key(system, machine) == key


def test_load_lock_parses_pins(tmp_path: Path) -> None:
    """A lock file entry becomes a ToolPin with its assets."""
    p = tmp_path / "tools.lock"
    p.write_text(LOCK.replace("HASH", "a" * 64), encoding="utf-8")
    pins = binaries.load_lock(p)
    assert pins["demo"].version == "1.2.3"
    assert pins["demo"].version_args == ("version",)
    assert pins["demo"].assets["windows-amd64"].sha256 == "a" * 64


def test_load_lock_rejects_bad_hash(tmp_path: Path) -> None:
    """A lock entry without a 64-hex SHA-256 is refused."""
    p = tmp_path / "tools.lock"
    p.write_text(LOCK.replace("HASH", "abc"), encoding="utf-8")
    with pytest.raises(ValueError, match="sha256"):
        binaries.load_lock(p)


def test_find_only_looks_in_bin_dir(tmp_path: Path) -> None:
    """find() never falls back to PATH: an unpinned copy elsewhere is not used."""
    assert binaries.find("python", bin_dir=tmp_path) is None
    exe = tmp_path / binaries.exe_name("demo")
    exe.write_bytes(b"")
    assert binaries.find("demo", bin_dir=tmp_path) == exe


def test_parse_version() -> None:
    """The first x.y.z in a tool's version output is its version."""
    assert binaries.parse_version("Application: grype\nVersion:  0.122.1\nSyft Version: v1.5.0") == "0.122.1"
    assert binaries.parse_version("osv-scanner version: 2.7.1\ncommit: abc") == "2.7.1"
    assert binaries.parse_version("no version here") is None


def test_check_reports_missing_and_mismatch(tmp_path: Path) -> None:
    """check() marks a missing binary and a wrong version as not ok, with the pinned version shown."""
    pins = {
        "demo": binaries.ToolPin(
            name="demo", version="1.2.3", version_args=("version",), checksums="", assets={}
        )
    }
    missing = binaries.check(pins, bin_dir=tmp_path)
    assert [(s.name, s.ok, s.found) for s in missing] == [("demo", False, None)]

    (tmp_path / binaries.exe_name("demo")).write_bytes(b"")
    wrong = binaries.check(pins, bin_dir=tmp_path, version_of=lambda path, pin: "9.9.9")
    assert (wrong[0].ok, wrong[0].found, wrong[0].pinned) == (False, "9.9.9", "1.2.3")
    right = binaries.check(pins, bin_dir=tmp_path, version_of=lambda path, pin: "1.2.3")
    assert right[0].ok is True


def test_load_images_refuses_missing_digest(tmp_path: Path) -> None:
    """An image pinned by tag only, without a sha256 digest, is refused."""
    p = tmp_path / "tools.lock"
    p.write_text(
        '[images.x]\nref = "docker.io/library/x:1"\nplatform = "linux/amd64"\ndigest = "latest"\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="digest"):
        binaries.load_images(p)
