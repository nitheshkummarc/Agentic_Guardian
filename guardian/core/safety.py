"""Input safety: git URL allow-list, safe unzip with size and count caps, consent record."""

import re
import zipfile
from collections.abc import Collection
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from guardian.core.models import Consent

# owner/repo with an optional .git; a leading '-' could be read as a git option.
_REPO_PATH = re.compile(r"^/[A-Za-z0-9_.][A-Za-z0-9_.-]*/[A-Za-z0-9_.][A-Za-z0-9_.-]*/?$")
_CHUNK = 1 << 16


class SafetyError(ValueError):
    """Input refused by a safety rule."""


def check_git_url(url: str, allowed_hosts: Collection[str]) -> str:
    """Return url if it is https://<allowed host>/<owner>/<repo>; raise SafetyError otherwise."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise SafetyError(f"only https git URLs: {url}")
    if parts.username or parts.password or parts.port is not None:
        raise SafetyError("credentials and ports are not allowed in the git URL")
    if parts.hostname not in allowed_hosts:
        raise SafetyError(f"host not in [sources] allow: {parts.hostname}")
    if parts.query or parts.fragment or ".." in parts.path or not _REPO_PATH.match(parts.path):
        raise SafetyError(f"git URL path must be /<owner>/<repo>: {parts.path}")
    return url


def safe_unzip(archive: Path, dest: Path, *, max_bytes: int, max_files: int) -> None:
    """Extract archive under dest; refuse escaping names, links, too many files or too many bytes."""
    with zipfile.ZipFile(archive) as z:
        infos = [i for i in z.infolist() if not i.is_dir()]
        if len(infos) > max_files:
            raise SafetyError(f"archive has {len(infos)} files, cap {max_files}")
        root = dest.resolve()
        total = 0
        for info in infos:
            name = PurePosixPath(info.filename.replace("\\", "/"))
            if name.is_absolute() or ".." in name.parts or ":" in info.filename:
                raise SafetyError(f"archive member escapes the target: {info.filename}")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise SafetyError(f"archive member is a symlink: {info.filename}")
            target = (root / name).resolve()
            if not target.is_relative_to(root):
                raise SafetyError(f"archive member escapes the target: {info.filename}")
            target.parent.mkdir(parents=True, exist_ok=True)
            # Count real bytes, not the header size, which an attacker controls.
            with z.open(info) as src, target.open("wb") as out:
                while chunk := src.read(_CHUNK):
                    total += len(chunk)
                    if total > max_bytes:
                        raise SafetyError(f"archive size over cap of {max_bytes} bytes")
                    out.write(chunk)


def consent(by: str, target: str) -> Consent:
    """Record that a named person agreed to analyse target; a blank name is refused."""
    if not by.strip():
        raise SafetyError("consent needs the name of the person running the analysis")
    return Consent(by=by.strip(), target=target, at=datetime.now(UTC))
