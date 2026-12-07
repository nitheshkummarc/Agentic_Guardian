"""Registry metadata and archives through core/http.py, cached, checked against registry hashes; never run."""

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

import httpx

from guardian.core import http, workspace
from guardian.core.models import ArchiveRef

# Strongest first; the comparison uses the first one both sides have (Task 4, registry trust).
ALGS = ("sha512", "sha384", "sha256", "sha1")
Verdict = Literal["match", "mismatch", "weak", "none"]
# Caps on reading an untrusted archive: entry count, bytes per file read.


class FetchError(Exception):
    """A registry query or download failed or was refused, or an archive did not match its hash."""


def parse_sri(value: str | None) -> dict[str, str]:
    """Return {algorithm: hex} from an SRI string ("sha512-<b64> sha1-<b64>"); bad parts dropped."""
    out: dict[str, str] = {}
    for part in (value or "").split():
        alg, _, b64 = part.partition("-")
        if alg in ALGS and alg not in out:
            try:
                out[alg] = base64.b64decode(b64, validate=True).hex()
            except (binascii.Error, ValueError):
                continue
    return out


def compare(lock: Mapping[str, str], registry: Mapping[str, str]) -> tuple[Verdict, str | None]:
    """Compare at the strongest algorithm both sides have; a sha1-only match is weak, never a tamper sign."""
    common = [a for a in ALGS if a in lock and a in registry]
    if not common:
        return "none", None
    alg = common[0]
    if lock[alg] != registry[alg]:
        return "mismatch", alg
    return ("weak" if alg == "sha1" else "match"), alg


def registry_json(
    url: str, *, cache: Path, http_cfg: Mapping[str, Any], transport: httpx.BaseTransport | None = None
) -> Any:
    """GET registry metadata once per URL; later calls read the copy under cache/meta/ (D63)."""
    path = cache / "meta" / f"{hashlib.sha256(url.encode()).hexdigest()}.json"
    if path.is_file():
        return json.loads(path.read_bytes())
    data = _get(url, http_cfg, transport)
    try:
        doc = json.loads(data)
    except ValueError as e:
        raise FetchError(f"registry answer is not JSON: {url}") from e
    path.parent.mkdir(parents=True, exist_ok=True)
    workspace.write_atomic(path, data)
    return doc


def download(
    ref: ArchiveRef, *, cache: Path, http_cfg: Mapping[str, Any], transport: httpx.BaseTransport | None = None
) -> Path:
    """Download ref.url into cache/archives/ if its registry hash matches; never unpacked here."""
    alg = next((a for a in ALGS if a in ref.hashes), None)
    if alg is None:
        raise FetchError(f"registry gives no hash for {ref.name}@{ref.version}")
    want = ref.hashes[alg]
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", f"{ref.name}-{ref.version}")
    dest = cache / "archives" / f"{safe}-{want[:16]}.tgz"
    if dest.is_file() and hashlib.new(alg, dest.read_bytes()).hexdigest() == want:
        return dest
    data = _get(ref.url, http_cfg, transport)
    got = hashlib.new(alg, data).hexdigest()
    if got != want:
        raise FetchError(f"{ref.name}@{ref.version}: {alg} of the download differs from the registry")
    dest.parent.mkdir(parents=True, exist_ok=True)
    workspace.write_atomic(dest, data)
    return dest


def fetched(name: str, version: str) -> str:
    """Return raw/-relative fetched/<name>@<version>.tgz: the run's copy agent tools may read (R4)."""
    return "fetched/" + re.sub(r"[^A-Za-z0-9._@-]", "_", f"{name}@{version}") + ".tgz"


def _get(url: str, http_cfg: Mapping[str, Any], transport: httpx.BaseTransport | None) -> bytes:
    """GET url under the [http] policy; a refusal or failure becomes FetchError."""
    try:
        return http.get_bytes(
            url,
            allowed_hosts=http_cfg["allowed_hosts"],
            max_bytes=http_cfg["max_bytes"],
            timeout_s=http_cfg["timeout_s"],
            transport=transport,
        )
    except http.HttpError as e:
        raise FetchError(str(e)) from e
