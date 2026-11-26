"""Tests for core/http.py: host allow-list, redirect rules, size caps."""

import hashlib
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest

from guardian.core import http

ALLOWED = {"good.example"}


def _transport(routes: dict[str, httpx.Response]) -> httpx.MockTransport:
    """Return a transport that answers each full URL from routes."""

    def handler(request: httpx.Request) -> httpx.Response:
        """Answer one request from the routes table."""
        return routes[str(request.url)]

    return httpx.MockTransport(handler)


def test_refuses_host_not_on_allow_list() -> None:
    """A request to a host outside the allow-list is refused before any I/O."""
    called: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        """Record the request; it must never happen."""
        called.append(request)
        return httpx.Response(200, content=b"x")

    with pytest.raises(http.HttpError, match="not allowed"):
        http.get_bytes(
            "https://evil.example/x",
            allowed_hosts=ALLOWED,
            max_bytes=100,
            timeout_s=5,
            transport=httpx.MockTransport(handler),
        )
    assert called == []


def test_refuses_plain_http() -> None:
    """Only https URLs are fetched."""
    with pytest.raises(http.HttpError, match="https"):
        http.get_bytes(
            "http://good.example/x",
            allowed_hosts=ALLOWED,
            max_bytes=100,
            timeout_s=5,
            transport=_transport({}),
        )


def test_refuses_cross_host_redirect_by_default() -> None:
    """A redirect to another host is refused when no redirect map allows it, even to an allowed host."""
    t = _transport(
        {"https://good.example/a": httpx.Response(302, headers={"location": "https://other.example/b"})}
    )
    with pytest.raises(http.HttpError, match="cross-host redirect"):
        http.get_bytes(
            "https://good.example/a",
            allowed_hosts=ALLOWED | {"other.example"},
            max_bytes=100,
            timeout_s=5,
            transport=t,
        )


def test_follows_same_host_redirect() -> None:
    """A redirect on the same host is followed."""
    t = _transport(
        {
            "https://good.example/a": httpx.Response(301, headers={"location": "/b"}),
            "https://good.example/b": httpx.Response(200, content=b"ok"),
        }
    )
    assert (
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=100, timeout_s=5, transport=t
        )
        == b"ok"
    )


def test_follows_redirect_listed_in_map() -> None:
    """A cross-host redirect named in the per-call redirect map is followed (D55)."""
    t = _transport(
        {
            "https://good.example/a": httpx.Response(
                302, headers={"location": "https://assets.example/b?sig=1"}
            ),
            "https://assets.example/b?sig=1": httpx.Response(200, content=b"bin"),
        }
    )
    body = http.get_bytes(
        "https://good.example/a",
        allowed_hosts=ALLOWED,
        max_bytes=100,
        timeout_s=5,
        redirects={"good.example": "assets.example"},
        transport=t,
    )
    assert body == b"bin"


def test_redirect_map_does_not_allow_other_targets() -> None:
    """The redirect map allows only its one target host for the given origin."""
    t = _transport(
        {"https://good.example/a": httpx.Response(302, headers={"location": "https://evil.example/b"})}
    )
    with pytest.raises(http.HttpError, match="cross-host redirect"):
        http.get_bytes(
            "https://good.example/a",
            allowed_hosts=ALLOWED,
            max_bytes=100,
            timeout_s=5,
            redirects={"good.example": "assets.example"},
            transport=t,
        )


def test_redirect_to_plain_http_refused() -> None:
    """A redirect that downgrades to http is refused."""
    t = _transport(
        {"https://good.example/a": httpx.Response(302, headers={"location": "http://good.example/b"})}
    )
    with pytest.raises(http.HttpError, match="https"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=100, timeout_s=5, transport=t
        )


def test_too_many_redirects() -> None:
    """A redirect loop stops with an error."""
    t = _transport({"https://good.example/a": httpx.Response(302, headers={"location": "/a"})})
    with pytest.raises(http.HttpError, match="redirects"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=100, timeout_s=5, transport=t
        )


def test_size_cap_on_declared_length() -> None:
    """A response whose Content-Length exceeds the cap is refused."""
    t = _transport({"https://good.example/a": httpx.Response(200, content=b"x" * 50)})
    with pytest.raises(http.HttpError, match="size cap"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=10, timeout_s=5, transport=t
        )


def test_size_cap_on_streamed_body() -> None:
    """A body without Content-Length is cut off once it passes the cap."""

    def chunks() -> Iterator[bytes]:
        """Yield 50 bytes in pieces with no declared length."""
        for _ in range(5):
            yield b"x" * 10

    t = _transport({"https://good.example/a": httpx.Response(200, content=chunks())})
    with pytest.raises(http.HttpError, match="size cap"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=10, timeout_s=5, transport=t
        )


def test_http_error_status_raises() -> None:
    """A 4xx or 5xx status is an error, never an empty body."""
    t = _transport({"https://good.example/a": httpx.Response(404)})
    with pytest.raises(http.HttpError, match="404"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=10, timeout_s=5, transport=t
        )


def test_download_writes_file_and_returns_sha256(tmp_path: Path) -> None:
    """download() writes the body and returns its SHA-256; a failed download leaves no file."""
    t = _transport(
        {
            "https://good.example/a": httpx.Response(200, content=b"payload"),
            "https://good.example/big": httpx.Response(200, content=b"x" * 50),
        }
    )
    dest = tmp_path / "out.bin"
    digest = http.download(
        "https://good.example/a", dest, allowed_hosts=ALLOWED, max_bytes=100, timeout_s=5, transport=t
    )
    assert dest.read_bytes() == b"payload"
    assert digest == hashlib.sha256(b"payload").hexdigest()
    bad = tmp_path / "big.bin"
    with pytest.raises(http.HttpError):
        http.download(
            "https://good.example/big", bad, allowed_hosts=ALLOWED, max_bytes=10, timeout_s=5, transport=t
        )
    assert sorted(p.name for p in tmp_path.iterdir()) == ["out.bin"]


def test_bad_content_length_is_refused() -> None:
    """A non-numeric Content-Length is refused with HttpError, never a crash (B-002)."""
    t = _transport(
        {"https://good.example/a": httpx.Response(200, headers={"content-length": "abc"}, content=b"x")}
    )
    with pytest.raises(http.HttpError, match="Content-Length"):
        http.get_bytes(
            "https://good.example/a", allowed_hosts=ALLOWED, max_bytes=10, timeout_s=5, transport=t
        )
