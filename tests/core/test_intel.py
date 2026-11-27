"""core/intel.py: KEV and EPSS parsed from real recorded responses, dated cache, batching, failures."""

import gzip
import json
import tomllib
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest

from guardian.core import config, intel

INTEL = Path(__file__).resolve().parents[1] / "fixtures" / "intel"
CHECKED = Path(__file__).resolve().parents[1] / "expected" / "intel-checked.toml"
DAY = date(2026, 11, 27)


def kev_bytes() -> bytes:
    """Return the real KEV feed recorded on 2026-11-27 (catalog 2026.11.25)."""
    return gzip.decompress((INTEL / "kev.json.gz").read_bytes())


def epss_doc() -> dict[str, Any]:
    """Return the real EPSS API response recorded for the fixture CVEs."""
    data: dict[str, Any] = json.loads((INTEL / "epss.json").read_bytes())
    return data


def checked() -> dict[str, Any]:
    """Return the hand-checked KEV and EPSS answers."""
    return tomllib.loads(CHECKED.read_text(encoding="utf-8"))


class FakeFeeds:
    """Mock transport serving the recorded feeds; EPSS answers only the CVEs asked, like the real API."""

    def __init__(self, fail: str | None = None) -> None:
        """Count requests per host; fail names a host that answers 503."""
        self.calls: list[str] = []
        self.fail = fail

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Answer one request from the recorded data."""
        self.calls.append(str(request.url))
        if request.url.host == self.fail:
            return httpx.Response(503)
        if request.url.host == "www.cisa.gov":
            return httpx.Response(200, content=kev_bytes())
        asked = parse_qs(request.url.query.decode())["cve"][0].split(",")
        doc = epss_doc()
        rows = [r for r in doc["data"] if r["cve"] in asked]
        body = {**doc, "total": len(rows), "data": rows}
        return httpx.Response(200, content=json.dumps(body).encode())

    def transport(self) -> httpx.MockTransport:
        """Return an httpx transport that calls this fake."""
        return httpx.MockTransport(self)


def http_cfg() -> dict[str, Any]:
    """Return the default [http] table."""
    http: dict[str, Any] = config.load()["http"]
    return http


def test_parse_kev_matches_the_hand_checked_catalog() -> None:
    """Every hand-checked KEV entry is listed (with date and ransomware use) or absent, as on cisa.gov."""
    kev = intel.parse_kev(kev_bytes())
    assert kev.catalog == "2026.11.25"
    assert len(kev.entries) == 1805  # the feed's own count, and the CSV's row count
    for exp in checked()["kev"]:
        entry = kev.entries.get(exp["cve"])
        assert (entry is not None) == exp["listed"], exp["cve"]
        if entry is not None:
            assert entry.date_added == exp["date_added"]
            assert entry.ransomware.lower() == exp["ransomware"].lower()


def test_parse_epss_matches_the_hand_checked_scores() -> None:
    """EPSS scores and percentiles equal the values read from first.org; a CVE without a score is absent."""
    scores = intel.parse_epss((INTEL / "epss.json").read_bytes())
    for exp in checked()["epss"]:
        got = scores[exp["cve"]]
        assert got.epss == float(exp["epss"]) and got.percentile == float(exp["percentile"])
        assert got.date == exp["date"]
    assert "CVE-2099-0001" not in scores


@pytest.mark.parametrize(
    "body",
    [
        b'{"status": "error", "status-code": 400, "total": 0, "data": []}',
        b'{"status": "OK", "total": 3, "data": [{"cve": "C", "epss": "1", "percentile": "1", "date": "d"}]}',
        b"not json",
    ],
    ids=["status", "paged", "json"],
)
def test_parse_epss_refuses_an_error_or_partial_response(body: bytes) -> None:
    """An EPSS error status, a response with more rows than it returned, or broken JSON raises IntelError."""
    with pytest.raises(intel.IntelError):
        intel.parse_epss(body)


def test_parse_kev_refuses_a_count_mismatch() -> None:
    """A KEV feed whose count differs from its entries raises IntelError (truncated download)."""
    doc = json.loads(kev_bytes())
    doc["vulnerabilities"] = doc["vulnerabilities"][:10]
    with pytest.raises(intel.IntelError):
        intel.parse_kev(json.dumps(doc).encode())


def test_kev_is_fetched_once_a_day_into_a_dated_cache(tmp_path: Path) -> None:
    """KEV is downloaded once into <root>/<day>/kev.json and reused within cache_days, refetched after."""
    fake = FakeFeeds()
    kev, path = intel.kev(tmp_path, DAY, 1, http_cfg(), transport=fake.transport())
    assert path == tmp_path / "2026-11-27" / "kev.json" and path.read_bytes() == kev_bytes()
    assert "CVE-2021-44228" in kev.entries
    intel.kev(tmp_path, date(2026, 11, 28), 1, http_cfg(), transport=fake.transport())
    assert len(fake.calls) == 1
    _, later = intel.kev(tmp_path, date(2026, 11, 29), 1, http_cfg(), transport=fake.transport())
    assert len(fake.calls) == 2 and later.parent.name == "2026-11-29"


def test_epss_asks_only_for_cves_not_cached_and_remembers_missing_scores(tmp_path: Path) -> None:
    """A second lookup asks only for new CVEs; a CVE without a score is cached as None, not asked again."""
    fake = FakeFeeds()
    first = intel.epss(tmp_path, DAY, 1, ["CVE-2021-44228", "CVE-2099-0001"], http_cfg(), fake.transport())
    assert first["CVE-2021-44228"] is not None and first["CVE-2021-44228"].epss == 0.99999
    assert first["CVE-2099-0001"] is None
    again = intel.epss(
        tmp_path, DAY, 1, ["CVE-2021-44228", "CVE-2099-0001", "CVE-2019-10744"], http_cfg(), fake.transport()
    )
    assert (
        len(fake.calls) == 2 and "CVE-2019-10744" in fake.calls[1] and "CVE-2021-44228" not in fake.calls[1]
    )
    assert again["CVE-2019-10744"] is not None and again["CVE-2099-0001"] is None


def test_epss_batches_long_cve_lists(tmp_path: Path) -> None:
    """More CVEs than one batch are split into several requests, each at most EPSS_BATCH ids."""
    fake = FakeFeeds()
    cves = [f"CVE-2099-{i:04d}" for i in range(intel.EPSS_BATCH + 5)]
    got = intel.epss(tmp_path, DAY, 1, cves, http_cfg(), fake.transport())
    assert len(fake.calls) == 2 and all(v is None for v in got.values()) and set(got) == set(cves)
    asked = [parse_qs(httpx.URL(c).query.decode())["cve"][0].split(",") for c in fake.calls]
    assert max(len(a) for a in asked) == intel.EPSS_BATCH


def test_no_cves_means_no_request(tmp_path: Path) -> None:
    """An empty CVE list returns {} without any request or cache file."""
    fake = FakeFeeds()
    assert intel.epss(tmp_path, DAY, 1, [], http_cfg(), fake.transport()) == {}
    assert fake.calls == [] and not list(tmp_path.rglob("*"))


@pytest.mark.parametrize("host", ["www.cisa.gov", "api.first.org"])
def test_a_failed_feed_raises_and_caches_nothing(tmp_path: Path, host: str) -> None:
    """An HTTP failure raises IntelError and leaves no cache file a later run would trust."""
    fake = FakeFeeds(fail=host)
    with pytest.raises(intel.IntelError):
        if host == "www.cisa.gov":
            intel.kev(tmp_path, DAY, 1, http_cfg(), transport=fake.transport())
        else:
            intel.epss(tmp_path, DAY, 1, ["CVE-2021-44228"], http_cfg(), fake.transport())
    assert not list(tmp_path.rglob("*.json"))


def test_intel_hosts_go_through_the_allow_list(tmp_path: Path) -> None:
    """With the intel hosts off the allow-list, no request is made: core/http.py refuses it."""
    fake = FakeFeeds()
    cfg = {**http_cfg(), "allowed_hosts": ["registry.npmjs.org"]}
    with pytest.raises(intel.IntelError):
        intel.kev(tmp_path, DAY, 1, cfg, transport=fake.transport())
    with pytest.raises(intel.IntelError):
        intel.epss(tmp_path, DAY, 1, ["CVE-2021-44228"], cfg, fake.transport())
    assert fake.calls == []
