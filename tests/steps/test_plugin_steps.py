"""Plugin hooks through the steps: s3 signals and leaks, s4 reachability and package scores, s8."""

import json
from datetime import date
from pathlib import Path
from typing import Any

from guardian.core import config, plugins
from guardian.core.base import PackageType
from guardian.core.models import S2Result, S3Result, S4Result, Secret, Vuln
from guardian.steps import s3_risks, s4_prioritise, s8_report
from tests.core.test_intel import FakeFeeds
from tests.packages.npm.test_npm import CFG, EXP, NPM, REAL, make_ctx, registry_transport
from tests.steps.test_s4_prioritise import factor
from tests.steps.test_s8_report import _finding_block
from tests.steps.test_signals_steps import signal

KIND = CFG["score"]["kinds"]["signal"]


def no_leaks() -> dict[str, Any]:
    """Default config with leaks off (no Gitleaks run) and any snapshot age allowed (no download)."""
    cfg = json.loads(json.dumps(CFG))
    cfg["leaks"]["enabled"] = False
    cfg["scanners"]["db_max_age_days"] = 36500
    return cfg


def test_s3_records_package_signals_with_ids_and_counts(tmp_path: Path) -> None:
    """risks() with the npm plugin writes package signals, numbered with the rest, and integrity counts."""
    ctx = make_ctx(tmp_path, "npm-app")
    res = s3_risks.risks(
        ctx.run, no_leaks(), registry=REAL, transport=registry_transport([]), fetch_root=tmp_path / "fetch"
    )
    pkg = [s for s in res.signals if s.target == "package"]
    assert {(s.rule, s.purl) for s in pkg} == {(s["rule"], s.get("purl")) for s in EXP["signals"]}
    assert [s.id for s in res.signals] == [f"S{i:04d}" for i in range(1, len(res.signals) + 1)]
    assert res.counts["integrity_mismatch"] == 1 and res.counts["signals"] == len(res.signals)
    assert res.plugin_errors == [] and ctx.run.read_step("s3", S3Result) == res


def test_s3_mixed_app_dockerfile_line_5_is_a_container_signal(tmp_path: Path) -> None:
    """mixed-app Dockerfile 'RUN npm install' (line 5) is npm-install-not-ci on the container target."""
    ctx = make_ctx(tmp_path, "mixed-app")
    res = s3_risks.risks(
        ctx.run, no_leaks(), registry=REAL, transport=registry_transport([]), fetch_root=tmp_path / "fetch"
    )
    hit = [s for s in res.signals if s.rule == "npm-install-not-ci"]
    assert [(s.file, s.line, s.target, s.severity) for s in hit] == [("Dockerfile", 5, "container", 0.3)]


class Broken(PackageType):
    """Every s3 and s4 hook raises."""

    name = "broken"
    purl_types = ("npm",)
    lockfiles = ("package-lock.json",)

    def signals(self, ctx: Any, components: Any) -> Any:
        """Fail."""
        raise RuntimeError("signals down")

    def build_file_signals(self, ctx: Any, path: str, text: str, target: Any) -> Any:
        """Fail."""
        raise RuntimeError("build down")

    def leaks(self, ctx: Any, paths: Any) -> Any:
        """Fail."""
        raise RuntimeError("leaks down")

    def reachability(self, ctx: Any, components: Any) -> Any:
        """Fail."""
        raise RuntimeError("reach down")


def test_failing_hooks_are_recorded_and_the_run_finishes(tmp_path: Path) -> None:
    """A plugin whose s3 and s4 hooks raise is reported per hook; repo rules still run (design rule 5)."""
    ctx = make_ctx(tmp_path, "mixed-app")
    reg = plugins.Registry(plugins={"broken": Broken()})
    cfg = no_leaks()
    res = s3_risks.risks(ctx.run, cfg, registry=reg, fetch_root=tmp_path / "fetch")
    assert sorted(e.hook for e in res.plugin_errors) == [
        "build_file_signals",
        "build_file_signals",
        "signals",
    ]
    assert {s.rule for s in res.signals} >= {"docker-latest-tag", "ci-unpinned-action"}
    s4 = s4_prioritise.prioritise(
        ctx.run,
        cfg,
        today=date(2026, 11, 27),
        transport=FakeFeeds().transport(),
        intel_root=tmp_path / "intel",
        registry=reg,
    )
    assert [(e.plugin, e.hook) for e in s4.plugin_errors] == [("broken", "reachability")]


def test_plugin_leaks_join_and_one_place_stays_one_secret(tmp_path: Path) -> None:
    """A plugin secret at a place Gitleaks already reported is dropped; the rest are renumbered K0001.."""
    ctx = make_ctx(tmp_path, "hostile-config")
    earlier = Secret(
        id="K0001",
        rule="npm-access-token",
        tool="gitleaks",
        description="",
        file=".npmrc",
        line=2,
        commit=None,
        date=None,
        at_head=True,
        test_or_docs=False,
        prefix="npm_",
        fingerprint=None,
        entropy=None,
        tags=[],
        evidence=[],
    )
    other = earlier.model_copy(update={"file": "app/config.py", "line": 3, "rule": "aws-access-token"})
    errors: list[Any] = []
    assert [k.rule for k in s3_risks._plugin_leaks(ctx, REAL, [earlier], errors)] == ["npm-access-token"]
    got = s3_risks._plugin_leaks(ctx, REAL, [other], errors)
    assert [(k.id, k.rule, k.file) for k in got] == [
        ("K0001", "npmrc-auth-token", ".npmrc"),
        ("K0002", "aws-access-token", "app/config.py"),
    ]
    assert errors == []


def test_package_signal_scores_follow_the_dev_flag() -> None:
    """Package signal: production 0.8, dev 0.3 for reachability and exposure; unknown dev keeps priors."""
    base = dict(
        rule="npm-typosquat", target="package", pattern="attack_pattern", severity=0.7, purl="pkg:npm/x@1"
    )
    prod = s4_prioritise.score_signal(signal(**base, dev=False), cfg=CFG)
    dev = s4_prioritise.score_signal(signal(**base, dev=True), cfg=CFG)
    unknown = s4_prioritise.score_signal(signal(**base, dev=None), cfg=CFG)
    for p, key in ((prod, "package_prod"), (dev, "package_dev")):
        assert (factor(p, "reachability").value, factor(p, "reachability").grade) == (
            KIND["reachability"][key],
            "verified",
        )
        assert (factor(p, "exposure").value, factor(p, "exposure").grade) == (
            KIND["exposure"][key],
            "verified",
        )
    assert factor(unknown, "reachability").value == KIND["priors"]["reachability"]
    assert factor(unknown, "exposure").grade == "unknown" and unknown.confidence == 70
    assert factor(prod, "severity").value == 0.7 and prod.score > dev.score


def _vuln(purl: str) -> Vuln:
    """A minimal inventory finding on purl."""
    return Vuln(
        id="V0001",
        purl=purl,
        advisory="GHSA-test",
        aliases=[],
        found_by=["grype"],
        severity="high",
        scores=[],
        cvss=None,
        fixed_in=[],
        version_source="inventory",
        locations=[],
        summary=None,
        evidence=[],
    )


def test_s4_uses_npm_reachability_with_its_import_site(tmp_path: Path) -> None:
    """prioritise() asks the plugin: lodash R1 at index.js:1 with evidence; minimist R0; level counts."""
    ctx = make_ctx(tmp_path, "npm-app")
    vulns = [
        _vuln("pkg:npm/lodash@4.17.4"),
        _vuln("pkg:npm/minimist@1.2.0").model_copy(update={"id": "V0002"}),
        _vuln("pkg:npm/ms@2.0.0").model_copy(update={"id": "V0003"}),
    ]
    ctx.run.write_step("s3", S3Result(status="ok", vulns=vulns))
    res = s4_prioritise.prioritise(
        ctx.run,
        CFG,
        today=date(2026, 11, 27),
        transport=FakeFeeds().transport(),
        intel_root=tmp_path / "intel",
        registry=REAL,
    )
    by = {p.finding: factor(p, "reachability") for p in res.priorities}
    assert by["V0001"].basis.startswith("R1 at index.js:1") and by["V0001"].evidence
    assert by["V0002"].value == CFG["score"]["kinds"]["vuln"]["reachability"]["r0"]
    assert by["V0003"].grade == "unknown"  # transitive, not imported
    assert (res.counts["reach_R0"], res.counts["reach_R1"]) == (len(EXP["reachability"]["R0"]), 2)
    assert ctx.run.read_step("s4", S4Result) == res


def test_report_shows_the_package_of_a_package_signal(tmp_path: Path) -> None:
    """s8: a package signal shows its purl and production or dev; a whole-lockfile signal says so."""
    ctx = make_ctx(tmp_path, "npm-app")
    ctx.run.write_step("s2", S2Result(status="ok"))
    sigs = [
        signal(
            rule="npm-typosquat",
            target="package",
            pattern="attack_pattern",
            severity=0.7,
            purl="pkg:npm/lodahs@1.0.0",
            dev=False,
            file="package-lock.json",
            line=34,
        ),
        signal(
            id="S0002",
            rule="npm-weak-integrity",
            target="package",
            severity=0.1,
            file="package-lock.json",
            line=0,
        ),
    ]
    ctx.run.write_step("s3", S3Result(status="ok", signals=sigs))
    s4_prioritise.prioritise(
        ctx.run,
        CFG,
        today=date(2026, 11, 27),
        transport=FakeFeeds().transport(),
        intel_root=tmp_path / "intel",
    )
    s8_report.report(ctx.run)
    html = (ctx.run.root / "report.html").read_text(encoding="utf-8")
    assert "pkg:npm/lodahs@1.0.0</code>, production" in _finding_block(html, "S0001")
    assert "whole file" in _finding_block(html, "S0002") and "unknown" in _finding_block(html, "S0002")


def test_npm_plugin_is_loaded_by_default() -> None:
    """config/guardian.toml enables every plugin folder, so the npm plugin is in a default run."""
    reg = plugins.discover(enabled=config.load()["plugins"]["enabled"])
    assert "npm" in reg.plugins and reg.errors == [] and NPM.name == "npm"
