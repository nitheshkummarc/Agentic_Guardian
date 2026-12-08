"""Stage checks after each step on every fixture (testing.md): s1, s2, s3, s4, s5, s8."""

import json
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from guardian.api.app import create_app
from guardian.core import config, dbcache, evidence, identity, plugins, workspace
from guardian.core.models import PlansResult, S1Result, S2Result, S3Result, S4Result, S5Result
from guardian.steps import (
    s1_intake,
    s2_inventory,
    s3_risks,
    s4_prioritise,
    s5_investigate,
    s5_plans,
    s8_report,
)
from tests.agents.conftest import Scripted, cite_first
from tests.core.test_intel import FakeFeeds
from tests.fixtures import build
from tests.steps.test_s3_risks import NO_SOURCE, _expected_groups
from tests.steps.test_s8_report import Numbers, steps_value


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
    """Run s1, s2 and (with a cached snapshot) s3 and s4 on every fixture once; return name to run folder."""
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
            s4_prioritise.prioritise(
                run,
                config.load(),
                today=date(2026, 11, 27),
                transport=FakeFeeds().transport(),
                intel_root=base / "intel",
            )
            s5_plans.plans(run, config.load(), reg)
            s5_investigate.investigate(run, config.load(), reg, Scripted(cite_first))
        s8_report.report(run)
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
    for k in res.secrets:
        assert k.evidence and all(store.get(e)["kind"] == "secret_match" for e in k.evidence)
    assert not (root / "work" / "leaks").exists()  # scan clones removed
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
    """Live s3: inventory findings equal the expected groups, from both scanners unless OSV-only."""
    root = runs[name]
    if not (root / "steps" / "s3.json").is_file():
        pytest.skip("no cached database snapshot: run scripts/probe_tools.py db")
    res = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    groups = _expected_groups(name)
    found = [v for v in res.vulns if v.version_source == "inventory"]
    assert {v.purl for v in found} == set(groups)
    assert len(found) == sum(len(g) for g in groups.values())
    only = {v["id"] for v in build.expected(name).get("vulns", []) if v.get("only") == "osv-scanner"}
    assert all(
        v.found_by == (["osv-scanner"] if v.advisory in only else ["grype", "osv-scanner"]) for v in found
    )


@pytest.mark.parametrize("name", build.NAMES)
def test_s4_invariants(runs: dict[str, Path], name: str) -> None:
    """s4: one score per finding and secret, 0..100 in its band; cited evidence exists; intel raw matches."""
    root = runs[name]
    if not (root / "steps" / "s4.json").is_file():
        pytest.skip("no cached database snapshot: run scripts/probe_tools.py db")
    res = S4Result.model_validate_json((root / "steps" / "s4.json").read_text(encoding="utf-8"))
    s3 = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    assert res.status == "ok", res.notes
    assert sorted(p.finding for p in res.priorities) == sorted(
        [v.id for v in s3.vulns] + [k.id for k in s3.secrets] + [g.id for g in s3.signals]
    )
    bands = config.load()["score"]["bands"]
    store = evidence.Store(root / "evidence.jsonl")
    for p in res.priorities:
        assert 0 <= p.score <= 100 and p.band == s4_prioritise.band(p.score, bands)
        assert sum(f.weight for f in p.factors) == 100
        for e in {e for f in p.factors for e in f.evidence}:
            store.get(e)
    for src in res.intel:
        assert src.status == "ok" and src.evidence is not None
        rec = store.get(src.evidence)
        assert rec["data"]["sha256"] == evidence.sha256(root / rec["ref"]), rec["ref"]


@pytest.mark.parametrize("name", build.NAMES)
def test_plans_invariants(runs: dict[str, Path], name: str) -> None:
    """plans: each finding in one plan; hashes recompute; manual has a reason; edits on own manifests."""
    root = runs[name]
    if not (root / "steps" / "plans.json").is_file():
        pytest.skip("no cached database snapshot: s3 and plans did not run")
    res = PlansResult.model_validate_json((root / "steps" / "plans.json").read_text(encoding="utf-8"))
    s3 = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    s1 = S1Result.model_validate_json((root / "steps" / "s1.json").read_text(encoding="utf-8"))
    routed = {(m.plugin, m.path) for m in s1.manifests}
    targets = [t for p in res.plans for t in p.targets]
    assert sorted(targets) == sorted([v.id for v in s3.vulns] + [s.id for s in s3.secrets])
    assert res.status == "ok" and not res.plugin_errors
    for p in res.plans:
        assert p.plan_hash == s5_plans.plan_hash(p)
        assert (p.kind == "manual") == (p.reason is not None) == (not p.edits), p.id
        if p.kind == "actionable":
            assert p.to_version is not None and all((p.plugin, e.file) in routed for e in p.edits), p.id


@pytest.mark.parametrize("name", build.NAMES)
def test_gate_a_invariants(runs: dict[str, Path], name: str) -> None:
    """A1, A2 over HTTP: a changed plan_hash and a manual approve are refused; refusals write nothing."""
    root = runs[name]
    if not (root / "steps" / "plans.json").is_file():
        pytest.skip("no cached database snapshot: s3 and plans did not run")
    plans = PlansResult.model_validate_json((root / "steps" / "plans.json").read_text(encoding="utf-8")).plans
    c = TestClient(
        create_app(root.parent, config.load(), plugins.discover()), base_url="http://127.0.0.1/api"
    )
    for p in plans:
        url = f"/runs/{root.name}/plans/{p.id}/decision"
        stale = {"plan_hash": "0" * 64, "decision": "approve", "name": "Tester"}
        assert c.post(url, json=stale).status_code == 409, p.id
        if p.kind == "manual":
            body = {"plan_hash": p.plan_hash, "decision": "approve", "name": "Tester"}
            assert c.post(url, json=body).status_code == 409, p.id
    assert c.post(f"/runs/{root.name}/sets").status_code == 409
    assert not (root / "approvals.json").exists()


@pytest.mark.parametrize("name", build.NAMES)
def test_s5_invariants(runs: dict[str, Path], name: str) -> None:
    """s5: only vulnerabilities get agents; kept claims cite allowed evidence; calls in the worst case."""
    root = runs[name]
    if not (root / "steps" / "s5.json").is_file():
        pytest.skip("no cached database snapshot: s3 to s5 did not run")
    res = S5Result.model_validate_json((root / "steps" / "s5.json").read_text(encoding="utf-8"))
    s3 = S3Result.model_validate_json((root / "steps" / "s3.json").read_text(encoding="utf-8"))
    s4 = S4Result.model_validate_json((root / "steps" / "s4.json").read_text(encoding="utf-8"))
    vulns = {v.id: v for v in s3.vulns}
    owned = {
        p.finding: set(vulns[p.finding].evidence) | {e for f in p.factors for e in f.evidence}
        for p in s4.priorities
        if p.finding in vulns
    }
    store = evidence.Store(root / "evidence.jsonl")
    assert res.status == "ok" and res.counts["calls"] <= res.worst_case
    assert len(res.opinions) == min(len(vulns), config.load()["agents"]["triage_top_n"])
    for o in res.opinions:
        assert o.finding in vulns  # never a secret (K) or signal (S) finding
        for r in o.calls():
            for c in (r.data or {}).get("claims", []):
                for e in c["evidence"]:
                    assert e in owned[o.finding] or store.get(e)["kind"] == "agent_tool", (o.finding, e)


@pytest.mark.parametrize("name", build.NAMES)
def test_s8_invariants(runs: dict[str, Path], name: str) -> None:
    """s8: report renders on every fixture; every keyed number in report.html equals steps/*.json."""
    root = runs[name]
    html = (root / "report.html").read_text(encoding="utf-8")
    parser = Numbers()
    parser.feed(html)
    assert parser.found or not (root / "steps" / "s3.json").is_file()
    for key, text in parser.found.items():
        assert float(text) == steps_value(root, key), key
