"""Stage checks after each step on every fixture (testing.md): s1, s2, s3."""

import json
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from guardian.core import config, dbcache, evidence, identity, plugins, workspace
from guardian.core.models import S1Result, S2Result, S3Result
from guardian.steps import s1_intake, s2_inventory, s3_risks
from tests.fixtures import build
from tests.steps.test_s3_risks import NO_SOURCE, _expected_groups


def scan_config() -> dict[str, Any]:
    """Return the default config with any snapshot age allowed: tests reuse the cache, never download."""
    cfg = config.load()
    cfg["scanners"]["db_max_age_days"] = 36500
    return cfg


def cached_snapshot() -> Path | None:
    """Return the cached database snapshot tests may scan with, or None."""
    cfg = scan_config()["scanners"]
    return dbcache.select(workspace.ROOT / cfg["db_cache"], date.today(), cfg["db_max_age_days"])


@pytest.fixture(scope="module")
def runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    """Run s1, s2 and (with a cached snapshot) s3 on every fixture once; return fixture name to run folder."""
    base = tmp_path_factory.mktemp("inv")
    snap = cached_snapshot()
    out = {}
    for name in build.NAMES:
        repo = build.build(name, base / "fixtures" / name)
        reg = plugins.discover()
        run, _ = s1_intake.intake(
            str(repo), consent_by="Tester", cfg=config.load(), runs_dir=base / "runs", registry=reg
        )
        s2_inventory.inventory(run, config.load(), reg)
        if snap is not None:
            s3_risks.risks(run, scan_config())
        out[name] = run.root
    return out


@pytest.mark.parametrize("name", build.NAMES)
def test_s1_invariants(runs: dict[str, Path], name: str) -> None:
    """s1: consent before any fetch; every routed manifest exists; nothing claimed twice; status ok."""
    root = runs[name]
    res = S1Result.model_validate_json((root / "steps" / "s1.json").read_text(encoding="utf-8"))
    events = [json.loads(line)["event"]["event"] for line in (root / "audit.jsonl").read_text().splitlines()]
    assert events.index("consent") < events.index("snapshot")
    assert res.status == "ok", res.notes
    for m in res.manifests:
        assert (root / "src" / m.path).is_file(), m.path
    assert not {m.path for m in res.manifests} & {c.path for c in res.conflicts}
    assert res.snapshot is not None and res.snapshot.history == "full"
    # Two paths: files walked by s1 equal git's own file list (.git itself never counted).
    assert res.files_seen == len(build._git(root / "src", "ls-files").splitlines())


@pytest.mark.parametrize("name", build.NAMES)
def test_s2_invariants(runs: dict[str, Path], name: str) -> None:
    """s2: no file components; edges only between known components; cited evidence exists; raw unchanged."""
    root = runs[name]
    res = S2Result.model_validate_json((root / "steps" / "s2.json").read_text(encoding="utf-8"))
    assert res.status == "ok", res.notes
    purls = {c.purl for c in res.components}
    assert len(purls) == len(res.components), "one component per purl"
    for c in res.components:
        assert identity.parse_purl(c.purl).type == c.type and c.type != "file"
    assert all(e.src in purls and e.dst in purls for e in res.edges)
    store = evidence.Store(root / "evidence.jsonl")
    for eid in {e for c in res.components for e in c.evidence} | set(res.raw.values()):
        store.get(eid)
    for name_, eid in res.raw.items():
        assert store.get(eid)["data"]["sha256"] == evidence.sha256(root / "raw" / name_)


@pytest.mark.parametrize("name", build.NAMES)
def test_s3_invariants(runs: dict[str, Path], name: str) -> None:
    """s3: cited evidence exists; raw files match hashes; snapshot recorded, verifiable, used by Grype."""
    root = runs[name]
    if not (root / "steps" / "s3.json").is_file():
        pytest.skip("no cached database snapshot: run scripts/probe_tools.py db")
    res = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    assert res.status == "ok", res.notes
    store = evidence.Store(root / "evidence.jsonl")
    for v in res.vulns:
        assert v.evidence and all(store.get(e)["kind"] == "vuln_match" for e in v.evidence)
    for s in res.scans:
        if s.evidence:
            rec = store.get(s.evidence)
            assert rec["data"]["sha256"] == evidence.sha256(root / rec["ref"]), rec["ref"]
    assert res.db is not None
    raw_db = (root / "raw" / "db_versions.json").read_text(encoding="utf-8")
    assert dbcache.DbVersions.model_validate_json(raw_db) == res.db
    assert dbcache.verify(res.db, workspace.ROOT / scan_config()["scanners"]["db_cache"]) is not None
    # Two paths: Grype's own report names the database checksum s3 recorded from import.json.
    grype = json.loads((root / "raw" / "grype.json").read_text(encoding="utf-8"))
    assert res.db.grype["source_checksum"] in unquote(grype["descriptor"]["db"]["status"]["from"])


@pytest.mark.parametrize("name", [n for n in build.NAMES if n not in NO_SOURCE])
def test_s3_live_findings_match_known_answers(runs: dict[str, Path], name: str) -> None:
    """Live s3: inventory findings equal the expected advisory groups, all from both scanners."""
    root = runs[name]
    if not (root / "steps" / "s3.json").is_file():
        pytest.skip("no cached database snapshot: run scripts/probe_tools.py db")
    res = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    groups = _expected_groups(name)
    found = [v for v in res.vulns if v.version_source == "inventory"]
    assert {v.purl for v in found} == set(groups)
    assert len(found) == sum(len(g) for g in groups.values())
    assert all(v.found_by == ["grype", "osv-scanner"] for v in found)
