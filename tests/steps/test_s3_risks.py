"""s3 vulnerabilities: Grype and OSV-Scanner records merged by shared ids; on real recorded tool output."""

import json
import re
import tomllib
from pathlib import Path, PurePath
from typing import Any

import pytest

from guardian.core import binaries, dbcache, evidence, proc, workspace
from guardian.core.models import Component, S2Result, S3Result, S4Result, S5Result, S8Result, Score
from guardian.steps import s2_inventory, s3_risks
from tests.core.test_dbcache import make_snap
from tests.fixtures import build

OUT = Path(__file__).resolve().parents[1] / "fixtures" / "tool-output"
PINS = {n: p.version for n, p in binaries.load_lock().items()}
FIXTURE = PurePath("@@FIXTURE@@")
BOTH = ["grype", "osv-scanner"]
# Neither Syft nor OSV-Scanner reads PEP 621 dependencies; the plugin's purl scan covers them (D72).
NO_SOURCE = {"python-pyproject-app"}
PURLS_RAW = "python-pyproject-app.purls.grype.json"
# Vulnerability half of s3 only; leaks have their own tests (test_s3_leaks.py).
S3_CFG: dict[str, Any] = {
    "scanners": {"db_cache": ".cache/db", "db_max_age_days": 1},
    "leaks": {"enabled": False},
}


def _raw(tool: str, name: str) -> bytes | None:
    """Return one recorded output file, or None when the tool wrote none."""
    path = OUT / f"{tool}-{PINS[tool]}" / name
    return path.read_bytes() if path.is_file() else None


def _components(name: str) -> list[Component]:
    """Return the s2 components of a fixture from its recorded Syft output."""
    raw = _raw("syft", f"{name}.syft.json")
    assert raw is not None
    return s2_inventory.parse_syft(json.loads(raw), "E0001").components


def _records(name: str) -> list[s3_risks.Record]:
    """Return Grype and OSV-Scanner records for a fixture's recorded output."""
    recs, _ = s3_risks.grype_records(json.loads(_raw("grype", f"{name}.grype.json") or b"{}"))
    osv = _raw("osv-scanner", f"{name}.osv.json")
    if osv is not None:
        recs += s3_risks.osv_records(json.loads(osv), FIXTURE)[0]
    for r in recs:
        r.evidence = "E0002" if r.tool == "grype" else "E0003"
    return recs


def _vulns(name: str) -> list[Any]:
    """Merge a fixture's recorded records onto its recorded inventory."""
    return s3_risks.merge(_records(name), _components(name))


def _expected_groups(name: str) -> dict[str, list[set[str]]]:
    """Group expected advisories per purl by shared ids, independently of s3 code."""
    out: dict[str, list[set[str]]] = {}
    for v in build.expected(name).get("vulns", []):
        ids = {v["id"], *v["aliases"]}
        groups = out.setdefault(v["purl"], [])
        hit = [g for g in groups if g & ids]
        for g in hit:
            groups.remove(g)
            ids |= g
        groups.append(ids)
    return out


@pytest.mark.parametrize("name", [n for n in build.NAMES if n not in NO_SOURCE])
def test_every_expected_advisory_is_one_finding_from_both_scanners(name: str) -> None:
    """Each expected advisory is one finding on its component, from both scanners unless OSV-only."""
    vulns = _vulns(name)
    for v in build.expected(name).get("vulns", []):
        hits = [f for f in vulns if f.purl == v["purl"] and v["id"] in {f.advisory, *f.aliases}]
        assert len(hits) == 1, v["id"]
        want = ["osv-scanner"] if v.get("only") == "osv-scanner" else BOTH
        assert hits[0].found_by == want and hits[0].version_source == "inventory", v["id"]


@pytest.mark.parametrize("name", [n for n in build.NAMES if n not in NO_SOURCE])
def test_inventory_findings_equal_expected_alias_groups(name: str) -> None:
    """Two paths: inventory findings per purl equal the expected advisories grouped by shared ids."""
    groups = _expected_groups(name)
    found = [f for f in _vulns(name) if f.version_source == "inventory"]
    assert {f.purl for f in found} == set(groups)
    for f in found:
        ids = {f.advisory, *f.aliases}
        assert sum(bool(g & ids) for g in groups[f.purl]) == 1, f.advisory
    assert len(found) == sum(len(g) for g in groups.values())


def test_pyproject_gap_gives_no_findings() -> None:
    """No tool reads PEP 621 dependencies: no finding is invented for the expected jinja2 advisories."""
    assert build.expected("python-pyproject-app")["vulns"]
    assert _vulns("python-pyproject-app") == []


def _jinja2() -> Component:
    """The component the Python plugin adds for pyproject.toml line 6 (found by python only)."""
    return Component(
        purl="pkg:pypi/jinja2@2.10",
        type="pypi",
        name="jinja2",
        version="2.10",
        locations=["pyproject.toml"],
        direct=True,
        found_by=["python"],
        evidence=["E0001"],
    )


def test_purl_scan_records_equal_known_answers() -> None:
    """Grype purl mode (locations null, grype 0.122.1) parses; jinja2 findings equal the expected groups."""
    doc = json.loads(_raw("grype", PURLS_RAW) or b"{}")
    assert all(m["artifact"]["locations"] is None for m in doc["matches"])
    recs, no_purl = s3_risks.grype_records(doc, s3_risks.GRYPE_PURLS)
    assert no_purl == 0 and {r.tool for r in recs} == {s3_risks.GRYPE_PURLS}
    assert all(r.location is None and r.fixed_in for r in recs)
    for r in recs:
        r.evidence = "E0002"
    vulns = s3_risks.merge(recs, [_jinja2()])
    groups = _expected_groups("python-pyproject-app")
    assert {v.purl for v in vulns} == set(groups)
    assert sorted(sorted({v.advisory, *v.aliases}) for v in vulns) == sorted(
        sorted(g) for g in groups[_jinja2().purl]
    )
    assert all(v.found_by == [s3_risks.GRYPE_PURLS] and v.locations == ["pyproject.toml"] for v in vulns)


def test_purl_scan_fix_is_preferred_like_grype() -> None:
    """The purl scan is Grype: its matched-range fix wins over OSV's list of every range's fix."""
    grype_p = s3_risks.Record(
        s3_risks.GRYPE_PURLS, "pkg:pypi/jinja2@2.10", {"GHSA-a"}, None, [], ["2.11.3"], None, None, {}, "E1"
    )
    osv = s3_risks.Record(
        s3_risks.OSV, "pkg:pypi/jinja2@2.10", {"GHSA-a"}, None, [], ["2.10.1", "2.11.3"], None, None, {}, "E2"
    )
    (v,) = s3_risks.merge([grype_p, osv], [_jinja2()])
    assert v.fixed_in == ["2.11.3"] and v.found_by == [s3_risks.GRYPE_PURLS, s3_risks.OSV]


def test_unpinned_requirement_is_version_assumed_by_the_scanner() -> None:
    """B-009: flask '>=2.0' gets OSV-Scanner's lower bound; kept visible, labelled scanner, not inventory."""
    vulns = _vulns("python-app")
    flask = [f for f in vulns if f.purl.startswith("pkg:pypi/flask")]
    assert flask and all(f.version_source == "scanner" and f.found_by == ["osv-scanner"] for f in flask)
    assert {f.purl for f in flask} == {"pkg:pypi/flask@2.0"}
    assert all(f.locations == ["requirements.txt"] for f in flask)
    assert all(f.version_source == "inventory" for f in vulns if f not in flask)


def test_go_version_prefix_still_joins_the_component() -> None:
    """B-019: OSV-Scanner's 0.3.0 and Syft's v0.3.0 join one component; nothing is labelled scanner-chosen."""
    vulns = _vulns("go-app")
    assert vulns and {f.purl for f in vulns} == {"pkg:golang/golang.org/x/text@v0.3.0"}
    assert all(f.version_source == "inventory" and f.found_by == BOTH for f in vulns)


def test_alias_overlap_merges_ids_from_both_scanners() -> None:
    """Grype's GHSA and OSV-Scanner's GO id for one advisory become one finding named by the GHSA id."""
    f = next(v for v in _vulns("go-app") if "GO-2020-0015" in {v.advisory, *v.aliases})
    assert f.advisory == "GHSA-5rcv-m4m3-hfh7"
    assert {"GO-2020-0015", "CVE-2020-14040"} <= set(f.aliases)
    assert f.evidence == ["E0002", "E0003"]


def test_finding_without_ghsa_is_named_by_its_own_id() -> None:
    """An advisory with no GHSA id keeps its ecosystem id, never its CVE alias."""
    assert any(v.advisory == "GO-2026-5970" for v in _vulns("go-app"))


@pytest.mark.parametrize("drop", ["grype", "osv-scanner"])
def test_one_sided_finding_stays_visible(drop: str) -> None:
    """D5 union: an advisory only one scanner reports is still a finding, labelled with that scanner."""
    target = "GHSA-jf85-cpcp-j695"
    recs = [r for r in _records("npm-app") if not (r.tool == drop and target in r.ids)]
    vulns = s3_risks.merge(recs, _components("npm-app"))
    f = next(v for v in vulns if v.advisory == target)
    assert f.found_by == [t for t in BOTH if t != drop]
    # npm-app.toml: MAL-2025-25502 is OSV-only already.
    base = {"grype": 1, "osv-scanner": 0}[drop]
    assert s3_risks.counts(vulns)["only_grype" if drop == "osv-scanner" else "only_osv"] == base + 1


def test_same_advisory_on_two_components_stays_two_findings() -> None:
    """Merging is per component: one advisory on two versions gives two findings."""
    comps = _components("npm-app")
    lodash = next(c for c in comps if c.name == "lodash")
    twin = lodash.model_copy(update={"purl": "pkg:npm/lodash@4.17.5", "version": "4.17.5"})
    recs = _records("npm-app")
    extra = [
        s3_risks.Record(**{**r.__dict__, "purl": twin.purl}) for r in recs if "GHSA-jf85-cpcp-j695" in r.ids
    ]
    vulns = s3_risks.merge(recs + extra, [*comps, twin])
    assert [v.purl for v in vulns if v.advisory == "GHSA-jf85-cpcp-j695"] == [lodash.purl, twin.purl]


def test_severity_cvss_and_fix_come_from_the_tools() -> None:
    """Severity, the publisher's CVSS and the fix equal the values read straight from Grype's raw match."""
    target = "GHSA-35jh-r3h4-6jhm"
    grype = json.loads(_raw("grype", "npm-app.grype.json") or b"{}")
    m = next(m for m in grype["matches"] if m["vulnerability"]["id"] == target)
    own = m["vulnerability"]["cvss"][0]
    f = next(v for v in _vulns("npm-app") if v.advisory == target)
    assert f.severity == m["vulnerability"]["severity"].lower()
    assert f.cvss is not None and (f.cvss.score, f.cvss.vector) == (
        own["metrics"]["baseScore"],
        own["vector"],
    )
    assert f.fixed_in == m["vulnerability"]["fix"]["versions"]
    assert f.locations == ["package-lock.json"]


@pytest.mark.parametrize("name", ["npm-app", "python-app", "go-app", "maven-app"])
def test_grype_records_equal_the_raw_match_fields(name: str) -> None:
    """Each Grype record carries its match's label, every CVSS entry with its source, and its fix versions."""
    doc = json.loads(_raw("grype", f"{name}.grype.json") or b"{}")
    recs, no_purl = s3_risks.grype_records(doc)
    assert no_purl == 0 and len(recs) == len(doc["matches"])
    for m, r in zip(doc["matches"], recs, strict=True):
        vul = m["vulnerability"]
        label = vul["severity"].lower()
        assert r.severity == ("low" if label == "negligible" else label)
        raw = [
            (v["namespace"], c.get("source"), c["version"], c["vector"], c["metrics"]["baseScore"])
            for v in (vul, *m["relatedVulnerabilities"])
            for c in v["cvss"]
        ]
        got = [
            (s.source.split("/")[0], s.source.partition("/")[2] or None, s.version, s.vector, s.score)
            for s in r.scores
        ]
        assert got == raw and all(s.tool == "grype" for s in r.scores)
        assert r.fixed_in == sorted(vul["fix"]["versions"])


@pytest.mark.parametrize("name", ["npm-app", "python-app", "maven-app"])
def test_osv_records_keep_vectors_and_release_versions(name: str) -> None:
    """OSV records keep each CVSS vector and max_severity; GIT ranges give no fix version (B-022)."""
    doc = json.loads(_raw("osv-scanner", f"{name}.osv.json") or b"{}")
    recs, _ = s3_risks.osv_records(doc, FIXTURE)
    pkgs = [p for r in doc["results"] for p in r["packages"]]
    groups = [(p, g) for p in pkgs for g in p["groups"]]
    assert len(recs) == len(groups)
    for (p, g), r in zip(groups, recs, strict=True):
        by_id = {v["id"]: v for v in p["vulnerabilities"]}
        vectors = [s["score"] for i in g["ids"] for s in by_id[i].get("severity") or []]
        assert [s.vector for s in r.scores if s.source != "max_severity"] == vectors
        stated = [m.group(1) if (m := re.match(r"CVSS:(\d\.\d)/", v)) else "2.0" for v in vectors]
        assert [s.version for s in r.scores if s.source != "max_severity"] == stated
        top = [s.score for s in r.scores if s.source == "max_severity"]
        assert top == ([float(g["max_severity"])] if g["max_severity"] else [])
        assert not any(re.fullmatch(r"[0-9a-f]{40}", f) for f in r.fixed_in), r.fixed_in


def test_merge_prefers_the_publisher_score_and_keeps_every_score() -> None:
    """debug GHSA-gxpj: GHSA's 3.7 (CVSS 3.1) is chosen over NVD's 5.3 (CVSS 3.0); both stay in scores."""
    target = "GHSA-gxpj-cx7g-858c"
    recs = [r for r in _records("npm-app") if target in r.ids]
    by_tool = {r.tool: r for r in recs}
    assert len(by_tool["osv-scanner"].fixed_in) > len(by_tool["grype"].fixed_in)
    f = next(v for v in _vulns("npm-app") if v.advisory == target)
    assert f.cvss is not None and (f.cvss.source, f.cvss.version, f.cvss.score) == (
        "github:language:javascript",
        "3.1",
        3.7,
    )
    assert {(s.source, s.version, s.score) for s in f.scores} >= {
        ("github:language:javascript", "3.1", 3.7),
        ("nvd:cpe/nvd@nist.gov", "3.0", 5.3),
        ("max_severity", None, 3.7),
    }
    assert f.fixed_in == by_tool["grype"].fixed_in


def _score(
    source: str, version: str | None, score: float | None, tool: str = "grype", vector: str = ""
) -> Score:
    """Build one Score for the choice-rule tests; vectors sort last unless given."""
    return Score(
        tool=tool, source=source, version=version, vector=vector or f"z-{source}-{version}", score=score
    )


def test_choose_cvss_order() -> None:
    """D57: publisher, NVD primary, then CNA scores; CVSS 3.x, then 4.0, then 2.0; max_severity last."""
    pub3, pub4 = _score("github:language:python", "3.1", 5.0), _score("github:language:python", "4.0", 9.0)
    nvd3, nvd4 = _score("nvd:cpe/nvd@nist.gov", "3.1", 9.8), _score("nvd:cpe/nvd@nist.gov", "4.0", 9.1)
    nvd2 = _score("nvd:cpe/nvd@nist.gov", "2.0", 10.0)
    # The CNA vector sorts first: only the source rank can put NVD primary ahead of it.
    cna3 = _score("nvd:cpe/security-advisories@github.com", "3.1", 9.9, vector="A")
    top = _score("max_severity", None, 10.0, tool="osv-scanner")
    vector_only = _score("GHSA-x", "3.1", None, tool="osv-scanner")
    assert s3_risks.choose_cvss([nvd3, pub4, pub3, top]) == pub3
    assert s3_risks.choose_cvss([nvd3, pub4]) == pub4
    assert s3_risks.choose_cvss([cna3, nvd2, nvd3]) == nvd3
    assert s3_risks.choose_cvss([nvd2, nvd4]) == nvd4
    assert s3_risks.choose_cvss([cna3, top]) == cna3
    assert s3_risks.choose_cvss([vector_only, top]) == top
    assert s3_risks.choose_cvss([vector_only]) is None


@pytest.mark.parametrize("name", ["npm-app", "python-app", "go-app", "maven-app", "mixed-app"])
def test_publisher_vector_is_the_same_in_both_tools(name: str) -> None:
    """Two paths: Grype's copy of a GHSA vector equals OSV-Scanner's copy of the same advisory."""
    checked = 0
    for f in _vulns(name):
        if f.found_by != BOTH or not f.advisory.startswith("GHSA-"):
            continue
        grype = {s.vector for s in f.scores if s.tool == "grype" and s.source.startswith("github:")}
        osv = {s.vector for s in f.scores if s.tool == "osv-scanner" and s.source == f.advisory}
        if grype and osv:
            assert grype == osv, f.advisory
            checked += 1
    assert checked > 0


def test_severity_known_to_one_tool_is_kept() -> None:
    """GO-2026-5970: Grype says high, OSV-Scanner has no label; the finding is high, not unknown."""
    recs = [r for r in _records("go-app") if "GO-2026-5970" in r.ids]
    assert {r.tool: r.severity for r in recs} == {"grype": "high", "osv-scanner": None}
    assert next(v for v in _vulns("go-app") if v.advisory == "GO-2026-5970").severity == "high"


def test_ghsa_names_the_finding_even_when_another_id_sorts_first() -> None:
    """An id that sorts before GHSA (Bitnami BIT-...) never names the finding."""
    recs = _records("npm-app")
    for r in recs:
        if "GHSA-jf85-cpcp-j695" in r.ids:
            r.ids.add("BIT-lodash-2019-10744")
    f = next(v for v in s3_risks.merge(recs, _components("npm-app")) if "BIT-lodash-2019-10744" in v.aliases)
    assert f.advisory == "GHSA-jf85-cpcp-j695"


def test_ids_are_sequential_in_purl_and_advisory_order() -> None:
    """Findings are numbered V0001.. after sorting by purl, then advisory id."""
    vulns = _vulns("mixed-app")
    assert [v.id for v in vulns] == [f"V{i:04d}" for i in range(1, len(vulns) + 1)]
    assert [(v.purl, v.advisory) for v in vulns] == sorted((v.purl, v.advisory) for v in vulns)


def test_osv_paths_lose_the_scanned_root_with_or_without_drive() -> None:
    """Source paths become relative to the scanned folder, also when printed without the drive (B-012)."""
    src = PurePath("D:/work/runs/x/src")
    assert s3_risks._rel("D:\\work\\runs\\x\\src\\a\\package-lock.json", src) == "a/package-lock.json"
    assert s3_risks._rel("work/runs/x/src/requirements.txt", src) == "requirements.txt"


# risks(): orchestration with scanner runs replaced by recorded output.


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Make a run with npm-app's s2 inventory and a fake snapshot; scanner calls replay recorded output."""
    run = workspace.new_run(tmp_path / "runs")
    run.write_step("s2", S2Result(status="ok", components=_components("npm-app")))
    snap = make_snap(tmp_path / "db", "2026-11-27", {"EcoA": b"aaa"})
    calls: dict[str, list[Any]] = {"grype": [], "osv": [], "fill": [], "purls": []}
    answers: dict[str, list[proc.ProcResult]] = {
        "grype": [proc.ProcResult((), 0, _raw("grype", "npm-app.grype.json") or b"", "", 0.0)],
        "osv": [proc.ProcResult((), 1, _raw("osv-scanner", "npm-app.osv.json") or b"", "", 0.0)],
        "purls": [proc.ProcResult((), 0, _raw("grype", PURLS_RAW) or b"", "", 0.0)],
    }

    def grype(sbom: Path, snapshot: Path) -> proc.ProcResult:
        """Replay Grype."""
        calls["grype"].append((sbom, snapshot))
        return answers["grype"].pop(0)

    def osv(src: Path, db_dir: Path, download: bool = False) -> proc.ProcResult:
        """Replay OSV-Scanner."""
        calls["osv"].append((src, db_dir, download))
        return answers["osv"].pop(0)

    def grype_purls(purls: Path, snapshot: Path) -> proc.ProcResult:
        """Replay Grype on a purl list; record the list it was given."""
        calls["purls"].append((purls, snapshot, purls.read_text(encoding="utf-8")))
        return answers["purls"].pop(0)

    monkeypatch.setattr(s3_risks.scanners, "grype", grype)
    monkeypatch.setattr(s3_risks.scanners, "grype_purls", grype_purls)
    monkeypatch.setattr(s3_risks.scanners, "osv", osv)
    monkeypatch.setattr(s3_risks.dbcache, "current", lambda *a, **k: snap)
    monkeypatch.setattr(s3_risks.dbcache, "fill_osv", lambda s, src: (calls["fill"].append(s), ["EcoB"])[1])
    return {"run": run, "snap": snap, "calls": calls, "answers": answers}


def _fail(code: int, err: str = "boom") -> proc.ProcResult:
    """A failed process result with no stdout."""
    return proc.ProcResult((), code, b"", err, 0.0)


def test_risks_merges_records_and_records_the_snapshot(setup: dict[str, Any]) -> None:
    """Both scanners ok: findings merged, snapshot hashes in raw/db_versions.json, raw output byte-equal."""
    run = setup["run"]
    res = s3_risks.risks(run, S3_CFG)
    # npm-app.toml: 15 advisories, 14 from both scanners (MAL-2025-25502 is OSV-only).
    assert res.status == "ok" and res.counts["vulns"] == 15 and res.counts["both"] == 14
    assert res.db == dbcache.versions(setup["snap"])
    assert S3Result.model_validate_json((run.root / "steps" / "s3.json").read_text(encoding="utf-8")) == res
    recorded = (run.root / "raw" / "db_versions.json").read_text(encoding="utf-8")
    assert dbcache.DbVersions.model_validate_json(recorded) == res.db
    assert run.raw_path("grype.json").read_bytes() == _raw("grype", "npm-app.grype.json")
    assert run.raw_path("osv.json").read_bytes() == _raw("osv-scanner", "npm-app.osv.json")
    store = evidence.Store(run.root / "evidence.jsonl")
    for v in res.vulns:
        assert all(store.get(e)["kind"] == "vuln_match" for e in v.evidence)
    (grype_call,) = setup["calls"]["grype"]
    assert grype_call == (run.raw_path("syft.json"), setup["snap"])
    assert setup["calls"]["osv"] == [(run.root / "src", dbcache.osv_dir(setup["snap"]), False)]


def test_one_failing_scanner_is_inconclusive_and_keeps_the_other(setup: dict[str, Any]) -> None:
    """Grype failing leaves OSV-Scanner's findings visible; the step is inconclusive, never ok."""
    setup["answers"]["grype"] = [_fail(1)]
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert res.status == "inconclusive"
    assert res.vulns and all(v.found_by == ["osv-scanner"] for v in res.vulns)
    assert any(n.startswith("grype failed") for n in res.notes)


def test_both_scanners_failing_is_failed(setup: dict[str, Any]) -> None:
    """No scanner result: status failed with zero findings, never a clean ok."""
    setup["answers"]["grype"] = [_fail(1)]
    setup["answers"]["osv"] = [_fail(127)]
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert res.status == "failed" and res.vulns == []


def test_missing_osv_database_is_fetched_then_rescanned(setup: dict[str, Any]) -> None:
    """Exit 127 for a missing ecosystem database: fill the snapshot once, scan again offline."""
    good = setup["answers"]["osv"][0]
    setup["answers"]["osv"] = [_fail(127, dbcache.MISSING_OSV_DB), good]
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert setup["calls"]["fill"] == [setup["snap"]]
    assert [c[2] for c in setup["calls"]["osv"]] == [False, False]
    assert res.status == "ok" and res.counts["both"] == 14
    assert any("EcoB" in n for n in res.notes)


def test_no_package_source_is_ok_with_a_note(setup: dict[str, Any]) -> None:
    """OSV-Scanner exit 128 'No package sources found' is a clean scan of nothing, recorded as such."""
    setup["answers"]["osv"] = [_fail(128, s3_risks.NO_SOURCE)]
    res = s3_risks.risks(setup["run"], S3_CFG)
    osv = next(s for s in res.scans if s.tool == "osv-scanner")
    assert osv.status == "ok" and osv.note and osv.evidence is None
    assert res.status == "ok"


def test_not_run_without_inventory(setup: dict[str, Any]) -> None:
    """s2 not ok: s3 is not_run and no scanner starts."""
    setup["run"].write_step("s2", S2Result(status="not_run"))
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert res.status == "not_run" and setup["calls"]["grype"] == [] == setup["calls"]["osv"]


def test_not_run_without_snapshot(setup: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """No usable database: not_run with the reason, no scan against anything else."""

    def no_db(*a: object, **k: object) -> Path:
        """Fail like a refused download."""
        raise dbcache.DbError("grype db update exit 1")

    monkeypatch.setattr(s3_risks.dbcache, "current", no_db)
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert res.status == "not_run" and "grype db update" in res.notes[0]
    assert setup["calls"]["grype"] == []


def test_plugin_only_components_get_a_purl_scan(setup: dict[str, Any]) -> None:
    """D72: a component no Syft artifact covers goes in raw/plugin-purls.txt, scanned on the snapshot."""
    run = setup["run"]
    s2 = run.read_step("s2", S2Result)
    no_version = _jinja2().model_copy(update={"purl": "pkg:pypi/click", "name": "click", "version": None})
    run.write_step("s2", s2.model_copy(update={"components": [*s2.components, _jinja2(), no_version]}))
    res = s3_risks.risks(run, S3_CFG)
    ((purls, snap, listed),) = setup["calls"]["purls"]
    assert (purls, snap) == (run.raw_path("plugin-purls.txt"), setup["snap"])
    assert listed == "pkg:pypi/jinja2@2.10\n"
    scan = next(s for s in res.scans if s.tool == s3_risks.GRYPE_PURLS)
    assert scan.status == "ok" and scan.version == PINS["grype"] and scan.evidence
    assert run.raw_path("grype-purls.json").read_bytes() == _raw("grype", PURLS_RAW)
    jinja = [v for v in res.vulns if v.purl == "pkg:pypi/jinja2@2.10"]
    assert len(jinja) == 6 and all(v.found_by == [s3_risks.GRYPE_PURLS] for v in jinja)
    assert res.counts["grype_purls"] == 6 and res.counts["plugin_purls"] == 1
    assert res.status == "ok" and res.counts["both"] == 14


def test_no_plugin_only_component_means_no_purl_scan(setup: dict[str, Any]) -> None:
    """Every component found by Syft: no purl list, no third scan, no grype-purls ScanRun."""
    res = s3_risks.risks(setup["run"], S3_CFG)
    assert setup["calls"]["purls"] == [] and not setup["run"].raw_path("plugin-purls.txt").exists()
    assert [s.tool for s in res.scans] == ["grype", "osv-scanner"] and res.counts["plugin_purls"] == 0


def test_failed_purl_scan_is_inconclusive(setup: dict[str, Any]) -> None:
    """A purl scan that fails leaves the step inconclusive with a note; the other scanners' findings stay."""
    run = setup["run"]
    s2 = run.read_step("s2", S2Result)
    run.write_step("s2", s2.model_copy(update={"components": [*s2.components, _jinja2()]}))
    setup["answers"]["purls"] = [_fail(1)]
    res = s3_risks.risks(run, S3_CFG)
    assert res.status == "inconclusive" and res.counts["both"] == 14
    assert any(n.startswith(f"{s3_risks.GRYPE_PURLS} failed") for n in res.notes)


def test_raw_output_is_never_replaced(setup: dict[str, Any]) -> None:
    """An existing raw/grype.json stops s3 (write-once) and keeps its bytes."""
    setup["run"].write_raw("grype.json", b"{}")
    with pytest.raises(FileExistsError):
        s3_risks.risks(setup["run"], S3_CFG)
    assert setup["run"].raw_path("grype.json").read_bytes() == b"{}"


def test_osv_only_fix_skips_backports_below_the_installed_version() -> None:
    """Log4Shell on log4j-core 2.14.1 lists backport fixes 2.12.2 and 2.3.1; only later fixes are kept."""
    recs = [r for r in _records("maven-app") if r.tool == "osv-scanner"]
    f = next(v for v in s3_risks.merge(recs, _components("maven-app")) if v.advisory == "GHSA-jfh8-c2jp-5v3q")
    assert f.fixed_in and not {"2.12.2", "2.3.1"} & set(f.fixed_in)
    assert all(int(x.split(".")[1]) > 14 for x in f.fixed_in)


def test_scanner_error_with_output_is_failed(setup: dict[str, Any]) -> None:
    """OSV-Scanner exit 127 still prints an empty result; that is a failed scan, never a clean one."""
    empty = b'{"results": [], "experimental_config": {}}'
    setup["answers"]["osv"] = [proc.ProcResult((), 127, empty, "Error during extraction", 0.0)]
    res = s3_risks.risks(setup["run"], S3_CFG)
    osv = next(s for s in res.scans if s.tool == "osv-scanner")
    assert osv.status == "failed" and osv.evidence is not None and res.status == "inconclusive"


def test_cli_run_runs_s3_and_fails_when_it_is_not_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """guardian run calls s3 after s2 and exits 1 when s3 is not ok."""
    from guardian import cli
    from guardian.core import workspace
    from guardian.core.models import Consent, PlansResult, S1Result, S6Result, Source
    from guardian.steps import sequence

    s1 = S1Result(
        status="ok",
        source=Source(kind="folder", location="x"),
        consent=Consent(by="T", target="x", at="2026-11-27T00:00:00Z"),
        snapshot=None,
    )
    run = workspace.new_run(tmp_path / "runs")
    monkeypatch.setattr(sequence.workspace, "new_run", lambda runs_dir: run)
    called: list[object] = []
    monkeypatch.setattr(sequence.s1_intake, "intake", lambda *a, **k: (run, s1))
    monkeypatch.setattr(sequence.s2_inventory, "inventory", lambda *a, **k: S2Result(status="ok"))
    reg = object()
    monkeypatch.setattr(sequence.plugins, "discover", lambda **k: reg)
    monkeypatch.setattr(
        sequence.s3_risks,
        "risks",
        lambda run, cfg, registry: (called.append((run, registry)), S3Result(status="inconclusive"))[1],
    )
    monkeypatch.setattr(
        sequence.s4_prioritise, "prioritise", lambda run, cfg, registry: S4Result(status="ok")
    )
    monkeypatch.setattr(sequence.s8_report, "report", lambda r: S8Result(status="ok", files=["report.html"]))
    monkeypatch.setattr(
        sequence.s5_investigate, "default_model", lambda cfg, role="", replay=None: (None, "x")
    )
    monkeypatch.setattr(
        sequence.s5_plans,
        "plans",
        lambda run, cfg, reg: PlansResult(status="ok", counts={"secret": 0, "major": 0}),
    )
    monkeypatch.setattr(
        sequence.s6_sandbox, "not_run", lambda run, why: S6Result(status="not_run", notes=[why])
    )
    monkeypatch.setattr(
        sequence.s5_investigate,
        "investigate",
        lambda *a: S5Result(status="not_run", provider=None, model=None, worst_case=0),
    )
    monkeypatch.setattr(
        cli.config,
        "load",
        lambda path: {"plugins": {"enabled": ["*"], "disabled": []}, "sources": {"allow": []}},
    )
    assert cli.main(["run", str(tmp_path), "--consent-by", "T"]) == 1
    assert called == [(run, reg)]  # s3 gets the loaded plugins


def _ghsa_checked() -> list[dict[str, Any]]:
    """Return the hand-checked advisories read from their GHSA pages (tests/expected/ghsa-checked.toml)."""
    path = Path(__file__).resolve().parents[1] / "expected" / "ghsa-checked.toml"
    return list(tomllib.loads(path.read_text(encoding="utf-8"))["advisories"])


@pytest.mark.parametrize("exp", _ghsa_checked(), ids=lambda e: e["ghsa"])
def test_finding_matches_the_publisher_page(exp: dict[str, Any]) -> None:
    """Severity, chosen CVSS (score, version, vector), fix and CVE equal the GitHub advisory page."""
    f = next(
        v for v in _vulns(exp["fixture"]) if v.purl == exp["purl"] and exp["ghsa"] in {v.advisory, *v.aliases}
    )
    assert f.advisory == exp["ghsa"] and exp["cve"] in f.aliases
    assert f.severity == exp["severity"]
    assert f.cvss is not None
    assert (f.cvss.version, f.cvss.score, f.cvss.vector) == (
        exp["cvss_version"],
        exp["cvss_score"],
        exp["cvss_vector"],
    )
    assert f.fixed_in == [exp["fixed_in"]]
