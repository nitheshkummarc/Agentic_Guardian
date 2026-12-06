"""core/fetch.py: hashes compared at one algorithm, cached metadata, checked downloads, nothing run."""

import ast
import base64
import hashlib
import json
from collections.abc import Callable
from pathlib import Path

import httpx
import pytest

from guardian.core import config, fetch, workspace
from guardian.core.models import ArchiveRef

REGISTRY = workspace.ROOT / "tests" / "fixtures" / "registry" / "npm"
HTTP = config.load()["http"]


def recorded(name: str) -> dict:
    """Return a recorded registry.npmjs.org version document (people fields removed)."""
    return json.loads((REGISTRY / f"{name}.json").read_text(encoding="utf-8"))


def mock(handler: Callable[[httpx.Request], httpx.Response], seen: list[str]) -> httpx.MockTransport:
    """Return a transport that records each requested URL before answering."""

    def wrap(request: httpx.Request) -> httpx.Response:
        """Record the URL, then answer."""
        seen.append(str(request.url))
        return handler(request)

    return httpx.MockTransport(wrap)


def test_parse_sri_reads_the_registry_integrity_and_drops_bad_parts() -> None:
    """dist.integrity (sha512, base64) becomes hex; unknown algorithms and bad base64 are dropped."""
    integrity = recorded("ms@2.0.0")["dist"]["integrity"]
    got = fetch.parse_sri(f"{integrity} md5-AAAA sha256-not*base64")
    assert got == {"sha512": base64.b64decode(integrity.split("-", 1)[1]).hex()}
    assert fetch.parse_sri(None) == {} and fetch.parse_sri("") == {}


def test_compare_uses_the_strongest_algorithm_both_sides_have() -> None:
    """Same algorithm on both sides: sha512 decides even when sha1 differs; no common algorithm is none."""
    a512, b512, a1, b1 = "aa" * 64, "bb" * 64, "11" * 20, "22" * 20
    assert fetch.compare({"sha512": a512, "sha1": a1}, {"sha512": a512, "sha1": b1}) == ("match", "sha512")
    assert fetch.compare({"sha512": a512}, {"sha512": b512, "sha1": a1}) == ("mismatch", "sha512")
    assert fetch.compare({"sha512": a512}, {"sha1": a1}) == ("none", None)


def test_sha1_only_gives_weak_integrity_not_a_tamper_finding() -> None:
    """A sha1-only lockfile entry equal to the registry shasum is weak; a different sha1 is a mismatch."""
    shasum = recorded("is-number@7.0.0")["dist"]["shasum"]
    assert fetch.compare({"sha1": shasum}, {"sha512": "aa" * 64, "sha1": shasum}) == ("weak", "sha1")
    assert fetch.compare({"sha1": "00" * 20}, {"sha1": shasum}) == ("mismatch", "sha1")


def test_registry_json_is_cached_per_url(tmp_path: Path) -> None:
    """The second query for one URL reads .cache/fetch/meta and makes no request (D63)."""
    seen: list[str] = []
    body = json.dumps(recorded("ms@2.0.0")).encode()
    t = mock(lambda r: httpx.Response(200, content=body), seen)
    url = "https://registry.npmjs.org/ms/2.0.0"
    first = fetch.registry_json(url, cache=tmp_path, http_cfg=HTTP, transport=t)
    again = fetch.registry_json(url, cache=tmp_path, http_cfg=HTTP, transport=t)
    assert first == again == recorded("ms@2.0.0") and seen == [url]


def test_registry_failure_raises_and_is_not_cached(tmp_path: Path) -> None:
    """A 404 or a refused host becomes FetchError and leaves no cache file."""
    t = mock(lambda r: httpx.Response(404), [])
    with pytest.raises(fetch.FetchError):
        fetch.registry_json(
            "https://registry.npmjs.org/nope/1.0.0", cache=tmp_path, http_cfg=HTTP, transport=t
        )
    with pytest.raises(fetch.FetchError, match="host not allowed"):
        fetch.registry_json("https://evil.invalid/x/1", cache=tmp_path, http_cfg=HTTP, transport=t)
    assert not (tmp_path / "meta").exists()


def test_download_keeps_only_an_archive_matching_the_registry_hash(tmp_path: Path) -> None:
    """A matching archive is stored under archives/; a different body raises and stores nothing."""
    data = b"tarball bytes"
    good = ArchiveRef(
        name="@s/pkg",
        version="1.0.0",
        url="https://registry.npmjs.org/@s/pkg/-/pkg-1.0.0.tgz",
        hashes={"sha512": hashlib.sha512(data).hexdigest(), "sha1": "00" * 20},
    )
    t = mock(lambda r: httpx.Response(200, content=data), [])
    path = fetch.download(good, cache=tmp_path, http_cfg=HTTP, transport=t)
    assert path.read_bytes() == data and path.parent == tmp_path / "archives" and "/" not in path.name
    bad = good.model_copy(update={"version": "2.0.0", "hashes": {"sha512": "ab" * 64}})
    with pytest.raises(fetch.FetchError, match="differs"):
        fetch.download(bad, cache=tmp_path, http_cfg=HTTP, transport=t)
    assert sorted(p.name for p in (tmp_path / "archives").iterdir()) == [path.name]


def test_fetch_never_executes_or_unpacks_anything() -> None:
    """core/fetch.py imports no subprocess, proc, tarfile, zipfile or os: it downloads and hashes only."""
    tree = ast.parse((workspace.ROOT / "guardian" / "core" / "fetch.py").read_text(encoding="utf-8"))
    names = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    names |= {
        f"{n.module}.{a.name}" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) for a in n.names
    }
    banned = (
        "subprocess",
        "os",
        "tarfile",
        "zipfile",
        "shutil",
        "guardian.core.proc",
        "guardian.core.sandbox",
    )
    assert not [n for n in names if n.split(".")[0] in banned or n in banned]
