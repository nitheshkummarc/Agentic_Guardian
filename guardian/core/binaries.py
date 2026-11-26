"""Find the pinned scanner binaries in tools/bin/ and check their versions against tools/tools.lock."""

import platform
import re
import sys
import tomllib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardian.core import proc, workspace

LOCK_PATH = workspace.ROOT / "tools" / "tools.lock"
BIN_DIR = workspace.ROOT / "tools" / "bin"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_VERSION = re.compile(r"(\d+\.\d+\.\d+)")
_ARCH = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64"}


@dataclass(frozen=True)
class Asset:
    """One release file for one platform: its URL and published SHA-256."""

    url: str
    sha256: str


@dataclass(frozen=True)
class ToolPin:
    """A tool pinned in tools.lock: version, version command, checksum list URL and assets per platform."""

    name: str
    version: str
    version_args: tuple[str, ...]
    checksums: str
    assets: Mapping[str, Asset]


@dataclass(frozen=True)
class ImagePin:
    """A sandbox image pinned in tools.lock: tag reference, platform and manifest digest."""

    name: str
    ref: str
    platform: str
    digest: str

    @property
    def pinned_ref(self) -> str:
        """Return ref@digest, the only form an image is pulled or run by."""
        return f"{self.ref}@{self.digest}"


@dataclass(frozen=True)
class BinaryStatus:
    """Result of checking one pinned tool: where it is, which version it reports, and whether that matches."""

    name: str
    pinned: str
    path: Path | None
    found: str | None
    ok: bool


def platform_key(system: str | None = None, machine: str | None = None) -> str:
    """Return the lock file platform key <os>-<arch> for this machine, or for the given names."""
    os_name = (system or platform.system()).lower()
    arch = (machine or platform.machine()).lower()
    return f"{os_name}-{_ARCH.get(arch, arch)}"


def load_lock(path: Path = LOCK_PATH) -> dict[str, ToolPin]:
    """Parse tools.lock into ToolPins; refuse an asset without a 64-hex SHA-256."""
    data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    pins = {}
    for name, entry in data.get("tools", {}).items():
        assets = {}
        for key, a in entry.get("assets", {}).items():
            if not _SHA256.match(a.get("sha256", "")):
                raise ValueError(f"{name} {key}: sha256 must be 64 lowercase hex characters")
            assets[key] = Asset(url=a["url"], sha256=a["sha256"])
        pins[name] = ToolPin(
            name=name,
            version=entry["version"],
            version_args=tuple(entry["version_args"]),
            checksums=entry.get("checksums", ""),
            assets=assets,
        )
    return pins


def load_images(path: Path = LOCK_PATH) -> dict[str, ImagePin]:
    """Parse the [images] table of tools.lock; refuse an image without a sha256 digest."""
    data: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    images = {}
    for name, entry in data.get("images", {}).items():
        digest = entry.get("digest", "")
        if not (digest.startswith("sha256:") and _SHA256.match(digest.removeprefix("sha256:"))):
            raise ValueError(f"image {name}: digest must be sha256:<64 hex>")
        images[name] = ImagePin(name=name, ref=entry["ref"], platform=entry["platform"], digest=digest)
    return images


def exe_name(name: str) -> str:
    """Return the binary file name for name on this OS (.exe on Windows)."""
    return f"{name}.exe" if sys.platform == "win32" else name


def find(name: str, bin_dir: Path = BIN_DIR) -> Path | None:
    """Return the pinned binary in bin_dir, or None; PATH is never searched."""
    path = bin_dir / exe_name(name)
    return path if path.is_file() else None


def parse_version(output: str) -> str | None:
    """Return the first x.y.z in a tool's version output, or None."""
    m = _VERSION.search(output)
    return m.group(1) if m else None


def run_version(path: Path, pin: ToolPin) -> str | None:
    """Run the binary's version command through core/proc.py and return the version it reports."""
    res = proc.run([str(path), *pin.version_args], timeout_s=30)
    return parse_version(res.stdout.decode("utf-8", errors="replace") + "\n" + res.stderr)


def check(
    pins: Mapping[str, ToolPin],
    bin_dir: Path = BIN_DIR,
    version_of: Callable[[Path, ToolPin], str | None] = run_version,
) -> list[BinaryStatus]:
    """Check each pinned tool: present in bin_dir and reporting exactly the pinned version."""
    out = []
    for name, pin in sorted(pins.items()):
        path = find(name, bin_dir)
        found = version_of(path, pin) if path else None
        out.append(
            BinaryStatus(name=name, pinned=pin.version, path=path, found=found, ok=found == pin.version)
        )
    return out
