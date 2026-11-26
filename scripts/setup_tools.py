"""Download the pinned scanner binaries from tools/tools.lock into tools/bin/, checking each SHA-256."""

import argparse
import os
import stat
import sys
import tarfile
import zipfile
from collections.abc import Callable
from pathlib import Path

from guardian.core import binaries, http, workspace

# GitHub serves release assets through one redirect to its asset host (D55).
ALLOWED_HOSTS = {"github.com"}
REDIRECTS = {"github.com": "release-assets.githubusercontent.com"}
MAX_BYTES = 200_000_000
TIMEOUT_S = 120

Downloader = Callable[..., str]


def extract_binary(asset: Path, member: str, dest: Path) -> Path:
    """Write only the top-level member named member from a zip or tar.gz (or the raw asset) to dest."""
    tmp = dest.with_name(dest.name + ".part")
    name = asset.name
    if name.endswith(".zip"):
        with zipfile.ZipFile(asset) as z:
            if member not in z.namelist():
                raise FileNotFoundError(f"{member} not in {name}")
            tmp.write_bytes(z.read(member))
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(asset, "r:gz") as t:
            info = next((m for m in t.getmembers() if m.name in (member, f"./{member}") and m.isfile()), None)
            fh = t.extractfile(info) if info else None
            if fh is None:
                raise FileNotFoundError(f"{member} not in {name}")
            tmp.write_bytes(fh.read())
    else:
        tmp.write_bytes(asset.read_bytes())
    tmp.chmod(tmp.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    os.replace(tmp, dest)
    return dest


def install(
    pin: binaries.ToolPin,
    platform_key: str,
    *,
    bin_dir: Path,
    download_dir: Path,
    download: Downloader = http.download,
) -> Path:
    """Download pin's asset for platform_key, refuse a SHA-256 mismatch, and install the binary in bin_dir."""
    asset = pin.assets.get(platform_key)
    if asset is None:
        raise KeyError(f"{pin.name} has no asset for {platform_key} in tools.lock")
    download_dir.mkdir(parents=True, exist_ok=True)
    bin_dir.mkdir(parents=True, exist_ok=True)
    archive = download_dir / asset.url.rsplit("/", 1)[-1]
    try:
        digest = download(
            asset.url,
            archive,
            allowed_hosts=ALLOWED_HOSTS,
            max_bytes=MAX_BYTES,
            timeout_s=TIMEOUT_S,
            redirects=REDIRECTS,
        )
        if digest != asset.sha256:
            raise ValueError(f"{pin.name}: SHA-256 mismatch, expected {asset.sha256}, got {digest}")
        exe = binaries.exe_name(pin.name)
        return extract_binary(archive, exe, bin_dir / exe)
    finally:
        archive.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    """Install every pinned tool that is missing or at the wrong version; print one line per tool."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true", help="reinstall even if the pinned version is present")
    args = ap.parse_args(argv)
    pins = binaries.load_lock()
    key = binaries.platform_key()
    for status in binaries.check(pins):
        if status.ok and not args.force:
            print(f"{status.name:12} {status.pinned} already installed")
            continue
        try:
            path = install(
                pins[status.name],
                key,
                bin_dir=binaries.BIN_DIR,
                download_dir=workspace.cache_dir("downloads"),
            )
            print(f"{status.name:12} {status.pinned} installed at {path.relative_to(workspace.ROOT)}")
        except (http.HttpError, ValueError, KeyError, FileNotFoundError) as e:
            print(f"{status.name:12} install FAILED: {e}", file=sys.stderr)
    bad = [s for s in binaries.check(pins) if not s.ok]
    for s in bad:
        print(f"{s.name:12} check FAILED: pinned {s.pinned}, found {s.found}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
