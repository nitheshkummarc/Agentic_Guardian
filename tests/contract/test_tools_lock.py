"""Contract between tools/tools.lock, scripts/setup_tools.py and the dependency pins."""

import hashlib
import importlib.util
import io
import tarfile
import tomllib
import zipfile
from pathlib import Path
from types import ModuleType

import pytest

from guardian.core import binaries, workspace

REQUIRED_TOOLS = {"syft", "grype", "osv-scanner", "gitleaks"}
PLATFORMS = {"windows-amd64", "linux-amd64", "darwin-arm64", "darwin-amd64"}


def _setup_module() -> ModuleType:
    """Load scripts/setup_tools.py as a module (scripts/ is not a package)."""
    spec = importlib.util.spec_from_file_location(
        "setup_tools", workspace.ROOT / "scripts" / "setup_tools.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_lock_pins_exactly_the_four_scanners() -> None:
    """tools.lock pins Syft, Grype, OSV-Scanner and Gitleaks and nothing else (D5, D7, D53)."""
    pins = binaries.load_lock()
    assert set(pins) == REQUIRED_TOOLS


def test_every_tool_has_every_platform_from_its_release() -> None:
    """Each tool has an asset per supported platform, served from that tool's own GitHub release."""
    for name, pin in binaries.load_lock().items():
        assert set(pin.assets) == PLATFORMS, name
        for asset in pin.assets.values():
            assert asset.url.startswith("https://github.com/"), asset.url
            assert f"/v{pin.version}/" in asset.url, asset.url
        assert f"/v{pin.version}/" in pin.checksums


def _zip_with(members: dict[str, bytes]) -> bytes:
    """Return a zip archive holding the given members."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, data in members.items():
            z.writestr(n, data)
    return buf.getvalue()


def _tar_with(members: dict[str, bytes]) -> bytes:
    """Return a gzip tar archive holding the given members."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for n, data in members.items():
            info = tarfile.TarInfo(n)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize("kind", ["zip", "tar.gz"])
def test_extract_takes_only_the_named_binary(tmp_path: Path, kind: str) -> None:
    """Only the tool binary is written; other members, including path-traversal names, are ignored."""
    st = _setup_module()
    members = {"../evil.txt": b"x", "README.md": b"r", "sub/demo": b"wrong-depth", "demo": b"BIN"}
    data = _zip_with(members) if kind == "zip" else _tar_with(members)
    archive = tmp_path / f"demo.{kind}"
    archive.write_bytes(data)
    out = tmp_path / "bin"
    out.mkdir()
    dest = st.extract_binary(archive, "demo", out / "demo")
    assert dest.read_bytes() == b"BIN"
    assert sorted(p.name for p in out.iterdir()) == ["demo"]
    assert not (tmp_path / "evil.txt").exists()


def test_extract_raw_binary(tmp_path: Path) -> None:
    """A release asset that is the binary itself is copied as is."""
    st = _setup_module()
    raw = tmp_path / "demo_windows_amd64.exe"
    raw.write_bytes(b"RAW")
    dest = st.extract_binary(raw, "demo.exe", tmp_path / "out.exe")
    assert dest.read_bytes() == b"RAW"


def test_extract_fails_when_binary_missing(tmp_path: Path) -> None:
    """An archive without the binary is an error, never a silent skip."""
    st = _setup_module()
    archive = tmp_path / "demo.zip"
    archive.write_bytes(_zip_with({"README.md": b"r"}))
    with pytest.raises(FileNotFoundError):
        st.extract_binary(archive, "demo", tmp_path / "demo")


def test_install_refuses_hash_mismatch(tmp_path: Path) -> None:
    """A download whose SHA-256 differs from tools.lock is deleted and nothing is installed."""
    st = _setup_module()
    good = _zip_with({binaries.exe_name("demo"): b"BIN"})
    pin = binaries.ToolPin(
        name="demo",
        version="1.0.0",
        version_args=("version",),
        checksums="",
        assets={"p": binaries.Asset(url="https://github.com/x/demo.zip", sha256="0" * 64)},
    )

    def fake_download(url: str, dest: Path, **kwargs: object) -> str:
        """Write the archive to dest as the real download would."""
        dest.write_bytes(good)
        return hashlib.sha256(good).hexdigest()

    bin_dir, dl_dir = tmp_path / "bin", tmp_path / "dl"
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        st.install(pin, "p", bin_dir=bin_dir, download_dir=dl_dir, download=fake_download)
    assert not any(bin_dir.glob("*"))
    assert not any(dl_dir.glob("*"))

    ok_pin = binaries.ToolPin(
        name="demo",
        version="1.0.0",
        version_args=("version",),
        checksums="",
        assets={
            "p": binaries.Asset(url="https://github.com/x/demo.zip", sha256=hashlib.sha256(good).hexdigest())
        },
    )
    dest = st.install(ok_pin, "p", bin_dir=bin_dir, download_dir=dl_dir, download=fake_download)
    assert dest == bin_dir / binaries.exe_name("demo")
    assert dest.read_bytes() == b"BIN"


def test_requirements_txt_matches_uv_lock() -> None:
    """requirements.txt pins the same versions uv.lock resolves for runtime dependencies."""
    lock = tomllib.loads((workspace.ROOT / "uv.lock").read_text(encoding="utf-8"))
    locked = {p["name"]: p["version"] for p in lock["package"] if p["name"] != "supply-guardian"}
    reqs = {}
    for line in (workspace.ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, version = line.split("==")
            reqs[name] = version
    assert reqs, "requirements.txt is empty"
    for name, version in reqs.items():
        assert locked.get(name) == version, name
    project = tomllib.loads((workspace.ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = {d.split("==")[0] for d in project["dependencies"]}
    assert direct <= set(reqs), "every direct runtime dependency is in requirements.txt"


def test_images_pinned_by_digest_for_linux_amd64() -> None:
    """Each sandbox image in tools.lock is pinned by a sha256 digest for linux/amd64 (D56)."""
    images = binaries.load_images()
    assert set(images) == {"npm", "python"}
    for img in images.values():
        assert img.platform == "linux/amd64"
        assert img.digest.startswith("sha256:") and len(img.digest) == 71
        assert "@" not in img.ref
