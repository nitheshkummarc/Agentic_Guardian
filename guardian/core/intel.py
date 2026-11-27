"""CISA KEV and FIRST EPSS through core/http.py, cached per day in <root>/<YYYY-MM-DD>/ (D33)."""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx

from guardian.core import http, workspace
from guardian.core.dbcache import DAY

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
# The API pages at 100 rows; 50 ids also keep the query string short.
EPSS_BATCH = 50


class IntelError(Exception):
    """A feed that failed, was refused by the HTTP policy, or answered with an error or partial body."""


@dataclass(frozen=True)
class KevEntry:
    """One CVE in CISA KEV: date added and known ransomware use as the feed states it."""

    cve: str
    date_added: str
    ransomware: str


@dataclass(frozen=True)
class Kev:
    """The KEV catalog: its version, release time and entries by CVE."""

    catalog: str
    released: str
    entries: dict[str, KevEntry]


@dataclass(frozen=True)
class Epss:
    """One EPSS score: probability of exploitation in 30 days, its percentile and score date."""

    cve: str
    epss: float
    percentile: float
    date: str


def _json(data: bytes, what: str) -> Any:
    """Return parsed JSON or raise IntelError naming the feed."""
    try:
        return json.loads(data)
    except ValueError as e:
        raise IntelError(f"{what}: not JSON: {e}") from e


def parse_kev(data: bytes) -> Kev:
    """Parse the KEV JSON feed; a count that differs from its entries raises IntelError."""
    doc = _json(data, "KEV")
    try:
        rows = doc["vulnerabilities"]
        if doc["count"] != len(rows):
            raise IntelError(f"KEV: count {doc['count']} but {len(rows)} entries")
        entries = {
            r["cveID"]: KevEntry(r["cveID"], r["dateAdded"], r["knownRansomwareCampaignUse"]) for r in rows
        }
        return Kev(doc["catalogVersion"], doc["dateReleased"], entries)
    except (KeyError, TypeError) as e:
        raise IntelError(f"KEV: unexpected shape: {e!r}") from e


def _epss_rows(doc: Any) -> list[dict[str, str]]:
    """Return the data rows of one EPSS response; an error status or a paged answer raises IntelError."""
    try:
        if doc["status"] != "OK":
            raise IntelError(f"EPSS: status {doc['status']!r}")
        rows: list[dict[str, str]] = doc["data"]
        if doc["total"] > len(rows):
            raise IntelError(f"EPSS: {doc['total']} rows, {len(rows)} returned")
        return rows
    except (KeyError, TypeError) as e:
        raise IntelError(f"EPSS: unexpected shape: {e!r}") from e


def _epss(row: Mapping[str, str]) -> Epss:
    """Return one EPSS row as Epss."""
    return Epss(row["cve"], float(row["epss"]), float(row["percentile"]), row["date"])


def parse_epss(data: bytes) -> dict[str, Epss]:
    """Parse one EPSS API response into scores by CVE; CVEs EPSS has no score for are absent."""
    return {r["cve"]: _epss(r) for r in _epss_rows(_json(data, "EPSS"))}


def _fresh_days(root: Path, today: date, cache_days: int) -> list[Path]:
    """Return day folders under root from today - cache_days to today, newest first."""
    if not root.is_dir():
        return []
    oldest = today - timedelta(days=cache_days)
    days = (p for p in root.iterdir() if p.is_dir() and DAY.fullmatch(p.name))
    return sorted((p for p in days if oldest <= date.fromisoformat(p.name) <= today), reverse=True)


def _get(url: str, http_cfg: Mapping[str, Any], transport: httpx.BaseTransport | None) -> bytes:
    """GET url under the [http] policy; any refusal or failure becomes IntelError."""
    try:
        return http.get_bytes(
            url,
            allowed_hosts=http_cfg["allowed_hosts"],
            max_bytes=http_cfg["max_bytes"],
            timeout_s=http_cfg["timeout_s"],
            transport=transport,
        )
    except http.HttpError as e:
        raise IntelError(str(e)) from e


def kev(
    root: Path,
    today: date,
    cache_days: int,
    http_cfg: Mapping[str, Any],
    transport: httpx.BaseTransport | None = None,
) -> tuple[Kev, Path]:
    """Return the KEV catalog and its cached feed file, downloading it at most once per cache_days."""
    # shortcut: old day folders are never pruned (about 2 MB a day); prune once runs are scheduled.
    for day in _fresh_days(root, today, cache_days):
        if (day / "kev.json").is_file():
            return parse_kev((day / "kev.json").read_bytes()), day / "kev.json"
    data = _get(KEV_URL, http_cfg, transport)
    catalog = parse_kev(data)  # a broken feed is never cached
    path = root / today.isoformat() / "kev.json"
    workspace.write_atomic(path, data)
    return catalog, path


def epss(
    root: Path,
    today: date,
    cache_days: int,
    cves: Iterable[str],
    http_cfg: Mapping[str, Any],
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Epss | None]:
    """Return EPSS per CVE (None: EPSS has no score); asks only for CVEs not cached within cache_days."""
    wanted = sorted(set(cves))
    days = _fresh_days(root, today, cache_days)
    known: dict[str, dict[str, str] | None] = {}
    for day in reversed(days):  # newer days overwrite older ones
        if (day / "epss.json").is_file():
            known.update(json.loads((day / "epss.json").read_text(encoding="utf-8")))
    missing = [c for c in wanted if c not in known]
    if missing:
        fetched: dict[str, dict[str, str] | None] = {}
        for i in range(0, len(missing), EPSS_BATCH):
            batch = missing[i : i + EPSS_BATCH]
            rows = {r["cve"]: r for r in _epss_rows(_json(_get(_query(batch), http_cfg, transport), "EPSS"))}
            fetched.update({c: rows.get(c) for c in batch})
        path = root / today.isoformat() / "epss.json"
        cached = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        workspace.write_atomic(path, json.dumps({**cached, **fetched}, indent=1, sort_keys=True).encode())
        known.update(fetched)
    return {c: (_epss(row) if (row := known[c]) else None) for c in wanted}


def _query(cves: list[str]) -> str:
    """Return the EPSS API URL for a batch of CVE ids."""
    return f"{EPSS_URL}?cve={','.join(cves)}"
