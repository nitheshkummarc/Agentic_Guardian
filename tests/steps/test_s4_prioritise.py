"""s4 prioritise, kind vuln: factors, grades, overrides, confidence and the step on recorded output."""

import gzip
import json
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from guardian.core import config, evidence, intel, workspace
from guardian.core.models import Component, S2Result, S3Result, S4Result, S5Result, S8Result, Score, Vuln
from guardian.steps import s4_prioritise
from tests.core.test_intel import INTEL, FakeFeeds
from tests.fixtures import build
from tests.steps.test_s3_risks import NO_SOURCE, OUT, _components, _vulns

DAY = date(2026, 11, 27)
CFG = config.load()
WEIGHTS = CFG["score"]["kinds"]["vuln"]["weights"]
PRIORS = CFG["score"]["kinds"]["vuln"]["priors"]
KEV = intel.parse_kev(gzip.decompress((INTEL / "kev.json.gz").read_bytes()))
EPSS: dict[str, intel.Epss | None] = {**intel.parse_epss((INTEL / "epss.json").read_bytes())}
PURL = "pkg:npm/lib@1.0.0"


def comp(**over: Any) -> Component:
    """Return an inventory component for PURL; direct and dev unknown unless given."""
    base: dict[str, Any] = dict(
        purl=PURL,
        type="npm",
        name="lib",
        version="1.0.0",
        locations=["package-lock.json"],
        found_by=["syft"],
        evidence=["E0001"],
    )
    return Component(**{**base, **over})


def vuln(**over: Any) -> Vuln:
    """Return a finding on PURL with a CVSS 3.1 score, a CVE with a real EPSS score and a fix."""
    score = Score(
        tool="grype",
        source="github:language:javascript",
        version="3.1",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        score=7.5,
    )
    base: dict[str, Any] = dict(
        id="V0001",
        purl=PURL,
        advisory="GHSA-aaaa-bbbb-cccc",
        aliases=["CVE-2019-10744"],
        found_by=["grype", "osv-scanner"],
        severity="high",
        scores=[score],
        cvss=score,
        fixed_in=["1.0.1"],
        version_source="inventory",
        locations=["package-lock.json"],
        summary=None,
        evidence=["E0002"],
    )
    return Vuln(**{**base, **over})


def score(v: Vuln, c: Component | None, **kw: Any) -> Any:
    """Score v with the real KEV and EPSS data unless kw replaces them."""
    args: dict[str, Any] = dict(kev=KEV, epss=EPSS, cfg=CFG)
    return s4_prioritise.score_vuln(v, c, **{**args, **kw})


def factor(p: Any, name: str) -> Any:
    """Return the factor called name."""
    return next(f for f in p.factors if f.name == name)


def test_score_is_the_weighted_sum_of_the_configured_factors() -> None:
    """Score = sum of weight x value over the five vuln factors, weights straight from config."""
    p = score(vuln(), comp(dev=False))
    assert {f.name: f.weight for f in p.factors} == WEIGHTS
    assert p.score == round(sum(f.weight * f.value for f in p.factors), 1)
    assert p.kind == "vuln" and p.finding == "V0001"


def test_severity_is_the_chosen_cvss_score_graded_verified() -> None:
    """Severity is Vuln.cvss over 10 (D57), verified, naming the CVSS version and citing the finding."""
    f = factor(score(vuln(), comp()), "severity")
    assert (f.value, f.grade) == (0.75, "verified") and "3.1" in f.basis and f.evidence == ["E0002"]


@pytest.mark.parametrize("label", ["critical", "high", "medium", "low"])
def test_no_cvss_takes_the_label_graded_heuristic(label: str) -> None:
    """R3-4: no CVSS score: severity from the publisher label at its configured value, heuristic."""
    f = factor(score(vuln(scores=[], cvss=None, severity=label), comp()), "severity")
    assert f.value == CFG["score"]["kinds"]["vuln"]["label_severity"][label] and f.grade == "heuristic"


def test_no_cvss_and_no_label_takes_the_prior() -> None:
    """No score and no label: severity is the prior, graded unknown."""
    f = factor(score(vuln(scores=[], cvss=None, severity=None), comp()), "severity")
    assert (f.value, f.grade) == (PRIORS["severity"], "unknown")


def test_no_cve_means_exploitability_unknown_never_zero() -> None:
    """R3-4: an advisory with no CVE gets the exploitability prior, graded unknown, with intel available."""
    p = score(vuln(aliases=[]), comp())
    f = factor(p, "exploitability")
    assert (f.value, f.grade) == (PRIORS["exploitability"], "unknown") and f.value > 0
    assert "CVE" in f.basis
    assert p.confidence < score(vuln(), comp()).confidence


def test_no_cvss_no_cve_advisory_is_scored_with_lower_confidence() -> None:
    """R3-4 whole case: label severity (heuristic), exploitability unknown, confidence lower by its weight."""
    full = score(vuln(), comp(dev=False), reach="R3")
    bare = score(vuln(aliases=[], scores=[], cvss=None), comp(dev=False), reach="R3")
    assert factor(bare, "severity").grade == "heuristic"
    assert factor(bare, "exploitability").grade == "unknown"
    assert full.confidence - bare.confidence == WEIGHTS["exploitability"]


def test_kev_listed_cve_is_exploitability_one_with_intel_evidence() -> None:
    """A CVE in CISA KEV gives exploitability 1.0, verified, citing the KEV evidence and its date added."""
    p = score(vuln(aliases=["CVE-2021-44228"]), comp(), evidence_ids={"kev": "E0009", "epss": "E0010"})
    f = factor(p, "exploitability")
    assert (f.value, f.grade, f.evidence) == (1.0, "verified", ["E0009"]) and "2021-12-10" in f.basis
    assert p.kev is True


def test_epss_is_the_highest_across_the_findings_cves() -> None:
    """Not in KEV: exploitability is the highest EPSS of the CVEs, verified, citing the EPSS evidence."""
    p = score(vuln(aliases=["CVE-2019-10744", "CVE-2021-23337"]), comp(), evidence_ids={"epss": "E0010"})
    f = factor(p, "exploitability")
    assert (f.value, f.grade, f.evidence) == (0.20608, "verified", ["E0010"]) and p.kev is False


def test_cve_without_an_epss_score_is_unknown() -> None:
    """A CVE neither in KEV nor scored by EPSS gets the prior, graded unknown."""
    f = factor(score(vuln(aliases=["CVE-2099-0001"]), comp(), epss={"CVE-2099-0001": None}), "exploitability")
    assert (f.value, f.grade) == (PRIORS["exploitability"], "unknown")


def test_unavailable_intel_is_unknown_never_zero() -> None:
    """KEV and EPSS both unavailable (off or failed): exploitability prior, unknown; kev stays None."""
    p = score(vuln(), comp(), kev=None, epss=None)
    f = factor(p, "exploitability")
    assert (f.value, f.grade) == (PRIORS["exploitability"], "unknown") and p.kev is None


def test_kev_alone_still_decides_when_epss_is_unavailable() -> None:
    """KEV listed with EPSS unavailable: still 1.0 verified."""
    f = factor(score(vuln(aliases=["CVE-2021-44228"]), comp(), epss=None), "exploitability")
    assert (f.value, f.grade) == (1.0, "verified")


@pytest.mark.parametrize(
    ("name", "unknown"),
    [
        ("severity", {"v": {"scores": [], "cvss": None, "severity": None}}),
        ("exploitability", {"v": {"aliases": []}}),
        ("reachability", {"reach": None}),
        ("exposure", {"c": {"dev": None}}),
    ],
)
def test_every_unknown_lowers_the_confidence_shown(name: str, unknown: dict[str, Any]) -> None:
    """R3-4: each factor turned unknown takes its prior and lowers confidence by exactly its weight."""
    full = score(vuln(), comp(dev=False), reach="R3")
    assert full.confidence == 100
    p = score(
        vuln(**unknown.get("v", {})),
        comp(**{"dev": False, **unknown.get("c", {})}),
        reach=unknown.get("reach", "R3"),
    )
    f = factor(p, name)
    assert (f.value, f.grade) == (PRIORS[name], "unknown")
    assert p.confidence == 100 - WEIGHTS[name]


def test_scanner_chosen_version_never_scores_or_reads_as_confirmed() -> None:
    """R3-5: version_source scanner: unconfirmed, version factors at most inferred and out of confidence."""
    v = vuln(version_source="scanner", aliases=["CVE-2021-44228"])
    sure = score(vuln(aliases=["CVE-2021-44228"]), comp(dev=False), reach="R3")
    maybe = score(v, None, reach="R3")
    assert sure.confirmed is True and maybe.confirmed is False
    for name in ("severity", "exploitability", "fix_availability"):
        assert factor(maybe, name).grade == "inferred", name
        assert "scanner" in factor(maybe, name).basis
    assert maybe.confidence < sure.confidence
    assert maybe.confidence == 100 - sum(
        WEIGHTS[n] for n in ("severity", "exploitability", "fix_availability", "exposure")
    )


@pytest.mark.parametrize(
    ("dev", "internet", "value"),
    [(True, True, 0.3), (True, False, 0.3), (False, True, 1.0), (False, False, 0.8)],
)
def test_exposure_from_dev_flag_and_internet_facing(dev: bool, internet: bool, value: float) -> None:
    """Exposure: dev-only 0.3, production 0.8, production and internet_facing 1.0, from the config tables."""
    cfg = json.loads(json.dumps(CFG))
    cfg["context"]["internet_facing"] = internet
    f = factor(score(vuln(), comp(dev=dev), cfg=cfg), "exposure")
    assert (f.value, f.grade) == (value, "verified")


def test_exposure_unknown_without_dev_flag() -> None:
    """No plugin has set dev: exposure is the prior, graded unknown."""
    f = factor(score(vuln(), comp()), "exposure")
    assert (f.value, f.grade) == (PRIORS["exposure"], "unknown")


def test_fix_availability_from_the_tools() -> None:
    """A fixed version listed gives 1.0 verified; none listed gives 0.0 heuristic (no tool names a fix)."""
    assert (factor(score(vuln(), comp()), "fix_availability").value, "verified") == (1.0, "verified")
    f = factor(score(vuln(fixed_in=[]), comp()), "fix_availability")
    assert (f.value, f.grade) == (0.0, "heuristic")


REACH = CFG["score"]["kinds"]["vuln"]["reachability"]


def test_reachability_unknown_without_source_search() -> None:
    """No source search (no plugin): reachability is the prior, graded unknown."""
    f = factor(score(vuln(), comp()), "reachability")
    assert (f.value, f.grade) == (PRIORS["reachability"], "unknown")


@pytest.mark.parametrize("level", ["R1", "R2", "R3"])
def test_reachability_levels_take_their_configured_values(level: str) -> None:
    """R1 imported 0.5, R2 advisory function used 0.8, R3 called in a request handler 1.0; never verified."""
    f = factor(score(vuln(), comp(), reach=level), "reachability")
    assert (f.value, f.grade) == (REACH[level.lower()], "heuristic") and level in f.basis


def test_r0_lowers_a_direct_dependency_no_file_imports() -> None:
    """R0: a direct dependency no app file imports takes r0 (0.1), heuristic."""
    f = factor(score(vuln(), comp(direct=True), reach="R0"), "reachability")
    assert (f.value, f.grade) == (REACH["r0"], "heuristic")


@pytest.mark.parametrize("case", ["transitive", "unknown_direct", "kev"])
def test_r0_never_lowers_transitive_unknown_or_kev(case: str) -> None:
    """R0 keeps the prior (unknown) for a transitive or not-known-direct package and a KEV-listed finding."""
    v = vuln(aliases=["CVE-2021-44228"]) if case == "kev" else vuln()
    c = comp(direct=case != "transitive") if case != "unknown_direct" else comp()
    f = factor(score(v, c, reach="R0"), "reachability")
    assert (f.value, f.grade) == (PRIORS["reachability"], "unknown") and "R0" in f.basis


def test_kev_with_r0_still_gets_the_high_floor() -> None:
    """A KEV-listed direct dependency with no import found is never demoted below kev_unknown_floor."""
    v = vuln(aliases=["CVE-2021-44228"], scores=[], cvss=None, severity="low", fixed_in=[])
    p = score(v, comp(direct=True, dev=True), reach="R0")
    assert p.score >= 65 and p.overrides == ["kev_unknown_floor"]


def test_kev_with_unknown_reachability_is_at_least_high() -> None:
    """Override: a KEV-listed finding with unknown reachability scores at least kev_unknown_floor."""
    v = vuln(aliases=["CVE-2021-44228"], scores=[], cvss=None, severity="low", fixed_in=[])
    p = score(v, comp(dev=True))
    assert p.raw_score < 65 <= p.score and p.overrides == ["kev_unknown_floor"] and p.band == "high"


def test_reachable_kev_is_critical() -> None:
    """Override: a KEV-listed finding at R1 (weakest reachable level) scores at least kev_reachable_floor."""
    v = vuln(aliases=["CVE-2021-44228"], scores=[], cvss=None, severity="low", fixed_in=[])
    p = score(v, comp(dev=True), reach="R1")
    assert p.raw_score < 85 <= p.score and p.overrides == ["kev_reachable_floor"] and p.band == "critical"


def test_direct_dependency_not_imported_is_capped_at_medium() -> None:
    """Import-search cap: direct, no import found (R0), not KEV: at most not_imported_cap."""
    top = Score(tool="grype", source="nvd", version="3.1", vector=None, score=10.0)
    v = vuln(aliases=["CVE-2099-0002"], scores=[top], cvss=top)
    hot = {
        "CVE-2099-0002": intel.Epss("CVE-2099-0002", 0.9, 0.99, "2026-11-26")
    }  # made-up high EPSS, not KEV
    p = score(v, comp(direct=True, dev=False), reach="R0", epss=hot)
    assert p.raw_score > 64 and p.score == 64 and p.overrides == ["not_imported_cap"] and p.band == "medium"


@pytest.mark.parametrize("case", ["kev", "transitive", "unknown_direct"])
def test_import_cap_never_applies_to_kev_transitive_or_unknown_direct(case: str) -> None:
    """The cap skips KEV-listed findings, transitive packages and packages not known to be direct."""
    v = vuln(scores=[Score(tool="grype", source="nvd", version="3.1", vector=None, score=10.0)])
    v.cvss = v.scores[0]
    c = comp(direct=case != "transitive", dev=False) if case != "unknown_direct" else comp(dev=False)
    if case == "kev":
        v.aliases = ["CVE-2021-44228"]
    p = score(v, c, reach="R0")
    assert "not_imported_cap" not in p.overrides and p.score > 64


@pytest.mark.parametrize(
    ("value", "band"),
    [
        (100, "critical"),
        (85, "critical"),
        (84.9, "high"),
        (65, "high"),
        (64.9, "medium"),
        (40, "medium"),
        (39.9, "low"),
        (15, "low"),
        (14.9, "info"),
        (0, "info"),
    ],
)
def test_bands_follow_the_configured_thresholds(value: float, band: str) -> None:
    """Bands: critical >= 85, high >= 65, medium >= 40, low >= 15, info below."""
    assert s4_prioritise.band(value, CFG["score"]["bands"]) == band


# The step on recorded output


def make_run(tmp_path: Path, name: str, status: str = "ok") -> workspace.Run:
    """Return a run with s2 and s3 written from a fixture's recorded tool output."""
    run = workspace.new_run(tmp_path / "runs")
    run.write_step("s2", S2Result(status="ok", components=_components(name)))
    vulns = _vulns(name) if name not in NO_SOURCE else []
    run.write_step("s3", S3Result(status=status, vulns=vulns))  # type: ignore[arg-type]
    return run


def step(
    run: workspace.Run, tmp_path: Path, fake: FakeFeeds | None = None, cfg: dict[str, Any] | None = None
) -> S4Result:
    """Run s4 on run with the fake feeds and a cache under tmp_path."""
    fake = fake or FakeFeeds()
    return s4_prioritise.prioritise(
        run, cfg or CFG, today=DAY, transport=fake.transport(), intel_root=tmp_path / "intel"
    )


@pytest.mark.parametrize("name", build.NAMES)
def test_every_finding_gets_one_score_in_range(tmp_path: Path, name: str) -> None:
    """Every s3 finding of every fixture gets exactly one priority, score 0..100, highest first."""
    run = make_run(tmp_path, name)
    res = step(run, tmp_path)
    s3 = run.read_step("s3", S3Result)
    assert res.status == "ok", res.notes
    assert sorted(p.finding for p in res.priorities) == sorted(v.id for v in s3.vulns)
    assert all(0 <= p.score <= 100 for p in res.priorities)
    assert [p.score for p in res.priorities] == sorted((p.score for p in res.priorities), reverse=True)
    assert run.read_step("s4", S4Result) == res
    assert json.loads((run.root / "run.json").read_text())["steps"]["s4"] == "ok"


@pytest.mark.parametrize("name", [n for n in build.NAMES if n not in NO_SOURCE])
def test_kev_findings_equal_greps_own_known_exploited_list(tmp_path: Path, name: str) -> None:
    """Two paths: CVEs s4 marks KEV-listed equal the CVEs Grype's database lists as known exploited."""
    grype = json.loads((OUT / "grype-0.122.1" / f"{name}.grype.json").read_text(encoding="utf-8"))
    theirs = {
        k["cve"]
        for m in grype["matches"]
        for r in (m["vulnerability"], *m.get("relatedVulnerabilities", []))
        for k in r.get("knownExploited") or []
    }
    run = make_run(tmp_path, name)
    res = step(run, tmp_path)
    vulns = {v.id: v for v in run.read_step("s3", S3Result).vulns}
    ours = {
        c
        for p in res.priorities
        if p.kev
        for c in [vulns[p.finding].advisory, *vulns[p.finding].aliases]
        if c in KEV.entries
    }
    assert ours == theirs


def test_log4shell_is_kev_and_at_least_high_on_maven_app(tmp_path: Path) -> None:
    """maven-app: GHSA-jfh8-c2jp-5v3q (CVE-2021-44228) is KEV, exploitability 1.0, band high or critical."""
    run = make_run(tmp_path, "maven-app")
    res = step(run, tmp_path)
    vulns = {v.id: v for v in run.read_step("s3", S3Result).vulns}
    p = next(p for p in res.priorities if vulns[p.finding].advisory == "GHSA-jfh8-c2jp-5v3q")
    assert p.kev is True and factor(p, "exploitability").value == 1.0 and p.band in ("high", "critical")


def test_intel_is_kept_in_the_run_with_evidence(tmp_path: Path) -> None:
    """raw/intel/ holds the KEV feed byte for byte and the EPSS rows used; evidence records hash both."""
    run = make_run(tmp_path, "maven-app")
    res = step(run, tmp_path)
    raw = run.root / "raw" / "intel"
    assert (raw / "kev.json").read_bytes() == gzip.decompress((INTEL / "kev.json.gz").read_bytes())
    rows = json.loads((raw / "epss.json").read_text(encoding="utf-8"))
    assert rows["CVE-2021-44228"]["epss"] == float("0.999990000")  # intel-checked.toml
    s3 = run.read_step("s3", S3Result)
    assert set(rows) == {c for v in s3.vulns for c in s4_prioritise.cves(v)}  # every CVE asked, B-026
    store = evidence.Store(run.root / "evidence.jsonl")
    for src in res.intel:
        assert src.status == "ok" and src.evidence is not None
        rec = store.get(src.evidence)
        assert rec["kind"] == "intel" and rec["data"]["sha256"] == evidence.sha256(run.root / rec["ref"])
    vulns = {v.id: v for v in run.read_step("s3", S3Result).vulns}
    comps = {c.purl: c for c in run.read_step("s2", S2Result).components}
    intel_ids = {s.evidence for s in res.intel}
    for p in res.priorities:
        v = vulns[p.finding]
        allowed = {*v.evidence, *comps[v.purl].evidence, *intel_ids}
        assert {e for f in p.factors for e in f.evidence} <= allowed
        assert factor(p, "exploitability").evidence == (
            [res.intel[0].evidence] if p.kev else [res.intel[1].evidence]
        )


def test_failed_feeds_make_s4_inconclusive_and_exploitability_unknown(tmp_path: Path) -> None:
    """KEV and EPSS failing: s4 still scores every finding, inconclusive, exploitability prior, unknown."""
    run = make_run(tmp_path, "npm-app")

    class Down(FakeFeeds):
        """Both feeds answer 503."""

        def __call__(self, request: Any) -> Any:
            """Answer 503."""
            self.calls.append(str(request.url))
            import httpx

            return httpx.Response(503)

    res = step(run, tmp_path, fake=Down())
    assert res.status == "inconclusive" and len(res.notes) == 2
    assert {s.status for s in res.intel} == {"failed"}
    assert all(factor(p, "exploitability").grade == "unknown" for p in res.priorities)


def test_disabled_intel_makes_no_request(tmp_path: Path) -> None:
    """[intel] kev and epss false: no request, sources not_run, exploitability unknown."""
    cfg = json.loads(json.dumps(CFG))
    cfg["intel"]["kev"] = cfg["intel"]["epss"] = False
    fake = FakeFeeds()
    res = step(make_run(tmp_path, "npm-app"), tmp_path, fake=fake, cfg=cfg)
    assert fake.calls == [] and {s.status for s in res.intel} == {"not_run"}
    assert all(factor(p, "exploitability").grade == "unknown" for p in res.priorities)


@pytest.mark.parametrize("status", ["not_run", "failed"])
def test_not_run_without_findings_to_score(tmp_path: Path, status: str) -> None:
    """s3 not_run or failed: s4 is not_run with a note, never an empty ok."""
    res = step(make_run(tmp_path, "npm-app", status=status), tmp_path)
    assert res.status == "not_run" and res.priorities == [] and res.notes


def test_inconclusive_s3_gives_inconclusive_s4(tmp_path: Path) -> None:
    """One scanner failed in s3: s4 scores what it has and stays inconclusive."""
    res = step(make_run(tmp_path, "npm-app", status="inconclusive"), tmp_path)
    assert res.status == "inconclusive" and res.priorities


def test_counts_match_the_priorities(tmp_path: Path) -> None:
    """counts per band, KEV, EPSS-scored, no-CVE and unconfirmed equal a recount of the priorities."""
    run = make_run(tmp_path, "python-app")
    res = step(run, tmp_path)
    for b in ("critical", "high", "medium", "low", "info"):
        assert res.counts[f"band_{b}"] == sum(p.band == b for p in res.priorities)
    assert res.counts["kev"] == sum(bool(p.kev) for p in res.priorities)
    assert res.counts["unconfirmed"] == sum(not p.confirmed for p in res.priorities) > 0
    assert res.counts["findings"] == len(res.priorities)
    # Second path: recount from the s3 findings, not from s4's own factors.
    vulns = run.read_step("s3", S3Result).vulns
    with_cve = [v for v in vulns if any(i.startswith("CVE-") for i in (v.advisory, *v.aliases))]
    assert res.counts["no_cve"] == len(vulns) - len(with_cve)
    assert res.counts["label_severity"] == sum(v.cvss is None and v.severity is not None for v in vulns)
    assert res.counts["no_severity"] == sum(v.cvss is None and v.severity is None for v in vulns)
    scored = {c for c, s in EPSS.items() if s is not None}
    assert res.counts["epss_scored"] == sum(
        not set(s4_prioritise.cves(v)) & set(KEV.entries) and bool(set(s4_prioritise.cves(v)) & scored)
        for v in vulns
    )


def test_cli_run_runs_s4_after_s3_and_fails_when_it_is_not_ok(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """guardian run calls s4 after s3, then s8, and exits 1 when s4 is not ok."""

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
    order: list[str] = []
    monkeypatch.setattr(sequence.s1_intake, "intake", lambda *a, **k: (run, s1))
    monkeypatch.setattr(sequence.s2_inventory, "inventory", lambda *a, **k: S2Result(status="ok"))
    reg = object()
    monkeypatch.setattr(sequence.plugins, "discover", lambda **k: reg)
    monkeypatch.setattr(
        sequence.s3_risks, "risks", lambda r, cfg, registry: (order.append("s3"), S3Result(status="ok"))[1]
    )
    monkeypatch.setattr(
        sequence.s4_prioritise,
        "prioritise",
        lambda r, cfg, registry: (
            order.append("s4" if r is run and registry is reg else "other"),
            S4Result(status="inconclusive"),
        )[1],
    )
    monkeypatch.setattr(
        sequence.s8_report,
        "report",
        lambda r: (order.append("s8"), S8Result(status="ok", files=["report.html"]))[1],
    )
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
        lambda *a: (order.append("s5"), S5Result(status="not_run", provider=None, model=None, worst_case=0))[
            1
        ],
    )
    monkeypatch.setattr(
        cli.config,
        "load",
        lambda path: {"plugins": {"enabled": ["*"], "disabled": []}, "sources": {"allow": []}},
    )
    assert cli.main(["run", str(tmp_path), "--consent-by", "T"]) == 1
    assert order == ["s3", "s4", "s5", "s8"]  # s8 always runs, even after an s4 that is not ok


def test_malformed_cve_ids_never_reach_the_epss_query() -> None:
    """Design rule 7: an alias that only starts with CVE- is not used as a CVE (no query injection)."""
    v = vuln(aliases=["CVE-2019-10744", "CVE-1&limit=1", "CVE-2019-10744x"])
    assert s4_prioritise.cves(v) == ["CVE-2019-10744"]
