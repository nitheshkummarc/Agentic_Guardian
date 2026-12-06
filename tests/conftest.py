"""Test-wide guards: no network (httpx or scanner database downloads); scans use the pinned snapshot."""

import os
from collections.abc import Iterator, Sequence
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest

from guardian.core import dbcache, proc, workspace

# Own .cache/pytest/pytest-of-<user>/pytest-N per session: a fixed --basetemp is wiped at each start (B-052).
os.environ.setdefault("PYTEST_DEBUG_TEMPROOT", str(workspace.cache_dir("pytest")))
# Known answers in tests/expected/ were checked on this snapshot; a newer one may differ.
TEST_SNAPSHOT = "2026-11-27"
DOWNLOADS = (("db", "update"), ("--download-offline-databases",))


class NetworkBlocked(httpx.ConnectError):
    """Raised for any real HTTP request made during tests."""


def _refuse(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
    """Refuse the request; tests pass an httpx.MockTransport instead."""
    raise NetworkBlocked(f"network blocked in tests: {request.url.host}", request=request)


@pytest.fixture(scope="session", autouse=True)
def no_network() -> Iterator[None]:
    """Block httpx and scanner database downloads, and pin scans to TEST_SNAPSHOT (testing.md, B-036)."""
    # Session scope: module-scoped fixtures (test_invariants runs) set up before function fixtures.
    with pytest.MonkeyPatch.context() as monkeypatch:
        _guard(monkeypatch)
        yield


def _guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Install the three patches."""
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", _refuse)
    real_run, real_select = proc.run, dbcache.select

    def run(argv: Sequence[str], **kwargs: Any) -> proc.ProcResult:
        """Refuse a Grype or OSV-Scanner database download; run anything else."""
        if any(all(w in argv for w in words) for words in DOWNLOADS):
            return proc.ProcResult(tuple(argv), 1, b"", "database download blocked in tests", 0.0)
        return real_run(argv, **kwargs)

    def select(root: Path, today: date, max_age_days: int) -> Path | None:
        """Return the pinned snapshot from the workspace cache when it exists; temp roots are unchanged."""
        pinned = root / TEST_SNAPSHOT
        if root.resolve() == workspace.cache_dir("db").resolve() and dbcache._import_json(pinned):
            return pinned
        return real_select(root, today, max_age_days)

    monkeypatch.setattr(proc, "run", run)
    monkeypatch.setattr(dbcache, "select", select)
