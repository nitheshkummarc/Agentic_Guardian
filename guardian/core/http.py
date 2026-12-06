"""HTTP on httpx: host allow-list, https only, no cross-host redirects, size caps, timeouts."""

import hashlib
import json
import re
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx

MAX_REDIRECTS = 5
# An error code is kept only in this shape: never free text, which may echo the request.
ERROR_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
_CHUNK = 1 << 16


class HttpError(Exception):
    """A request refused by policy or failed: host, scheme, redirect, size cap, status or transport."""

    def __init__(
        self,
        message: str,
        status: int | None = None,
        retry_after: float | None = None,
        code: str | None = None,
    ) -> None:
        """Keep the HTTP status, a server's Retry-After seconds and its error code when there are any."""
        super().__init__(message)
        self.status = status
        self.retry_after = retry_after
        self.code = code


def get_bytes(
    url: str,
    *,
    allowed_hosts: Collection[str],
    max_bytes: int,
    timeout_s: float,
    redirects: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> bytes:
    """GET url under the policy and return the body, at most max_bytes."""
    with _open(url, allowed_hosts, max_bytes, timeout_s, redirects, transport) as chunks:
        return b"".join(chunks)


def download(
    url: str,
    dest: Path,
    *,
    allowed_hosts: Collection[str],
    max_bytes: int,
    timeout_s: float,
    redirects: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Stream url into dest under the policy and return the SHA-256 hex; dest is removed on any failure."""
    sha = hashlib.sha256()
    part = dest.with_name(dest.name + ".part")
    try:
        with (
            _open(url, allowed_hosts, max_bytes, timeout_s, redirects, transport) as chunks,
            part.open("wb") as fh,
        ):
            for chunk in chunks:
                sha.update(chunk)
                fh.write(chunk)
        part.replace(dest)
    finally:
        part.unlink(missing_ok=True)
    return sha.hexdigest()


def post_json(
    url: str,
    body: Mapping[str, Any],
    *,
    headers: Mapping[str, str],
    allowed_hosts: Collection[str],
    max_bytes: int,
    timeout_s: float,
    transport: httpx.BaseTransport | None = None,
) -> Any:
    """POST body as JSON under the policy, never following a redirect; return the decoded answer."""
    current = httpx.URL(url)
    _check_url(current, allowed_hosts)
    try:
        with (
            httpx.Client(timeout=timeout_s, follow_redirects=False, transport=transport) as client,
            client.stream("POST", current, json=dict(body), headers=dict(headers)) as resp,
        ):
            if resp.is_redirect:
                raise HttpError(f"redirect refused for POST to {current.host}")
            # Status and error code only: an error body may echo the request.
            if resp.status_code >= 400:
                code = _error_code(b"".join(_capped(resp.iter_bytes(_CHUNK), 65536)))
                raise HttpError(
                    f"HTTP {resp.status_code}{f' {code}' if code else ''} for {current.host}{current.path}",
                    resp.status_code,
                    _seconds(resp.headers.get("retry-after")),
                    code,
                )
            data = b"".join(_capped(resp.iter_bytes(_CHUNK), max_bytes))
    except httpx.HTTPError as e:
        raise HttpError(f"request failed for {current.host}: {type(e).__name__}") from e
    try:
        return json.loads(data)
    except ValueError as e:
        raise HttpError(f"answer from {current.host} is not JSON") from e


def _error_code(body: bytes) -> str | None:
    """Return error.code from a JSON error body when it is a short snake_case token, else None."""
    try:
        err = json.loads(body).get("error")
        code = err.get("code") if isinstance(err, dict) else None
    except (ValueError, AttributeError):
        return None
    return code if isinstance(code, str) and ERROR_CODE.fullmatch(code) else None


def _seconds(value: str | None) -> float | None:
    """Return a Retry-After value in seconds; an HTTP date or junk gives None."""
    try:
        return max(0.0, float(value)) if value is not None else None
    except ValueError:
        return None


def _check_url(url: httpx.URL, allowed_hosts: Collection[str]) -> None:
    """Refuse a non-https URL or a host outside the allow-list."""
    if url.scheme != "https":
        raise HttpError(f"only https is allowed: {url}")
    if url.host not in allowed_hosts:
        raise HttpError(f"host not allowed: {url.host}")


@contextmanager
def _open(
    url: str,
    allowed_hosts: Collection[str],
    max_bytes: int,
    timeout_s: float,
    redirects: Mapping[str, str] | None,
    transport: httpx.BaseTransport | None,
) -> Iterator[Iterator[bytes]]:
    """Follow allowed redirects by hand and yield the final body as capped chunks."""
    redirects = redirects or {}
    current = httpx.URL(url)
    _check_url(current, allowed_hosts)
    with httpx.Client(timeout=timeout_s, follow_redirects=False, transport=transport) as client:
        for _ in range(MAX_REDIRECTS + 1):
            try:
                with client.stream("GET", current) as resp:
                    if resp.is_redirect:
                        nxt = current.join(resp.headers["location"])
                        if nxt.scheme != "https":
                            raise HttpError(f"only https is allowed: redirect to {nxt}")
                        # D55: cross-host hop only if the map names this exact pair.
                        if nxt.host != current.host and redirects.get(current.host) != nxt.host:
                            raise HttpError(f"cross-host redirect refused: {current.host} -> {nxt.host}")
                        current = nxt
                        continue
                    if resp.status_code >= 400:
                        raise HttpError(f"HTTP {resp.status_code} for {current.host}{current.path}")
                    declared = resp.headers.get("content-length")
                    if declared is not None and (not declared.isdigit() or int(declared) > max_bytes):
                        raise HttpError(
                            f"size cap exceeded or bad Content-Length: {declared!r} > {max_bytes}"
                        )
                    yield _capped(resp.iter_bytes(_CHUNK), max_bytes)
                    return
            except httpx.HTTPError as e:
                raise HttpError(f"request failed for {current.host}: {e}") from e
    raise HttpError(f"too many redirects (> {MAX_REDIRECTS}) from {url}")


def _capped(chunks: Iterator[bytes], max_bytes: int) -> Iterator[bytes]:
    """Yield chunks and raise once their total passes max_bytes."""
    total = 0
    for chunk in chunks:
        total += len(chunk)
        if total > max_bytes:
            raise HttpError(f"size cap exceeded: more than {max_bytes} bytes")
        yield chunk
