"""s5 plans: lowest fixing version per package, manual plans (v1 limits, secrets), plan_hash."""

import json
from pathlib import Path
from typing import Any

import pytest

from guardian.core import identity, plugins
from guardian.core.base import PackageType
from guardian.core.models import Edit, Fix, PlansResult, S2Result, S3Result, Secret, Vuln
from guardian.steps import s3_risks, s5_plans
from tests.packages.npm.test_npm import EXP, REAL, make_ctx, registry_transport
from tests.steps.test_plugin_steps import no_leaks

KEY = identity.generic_version_key


def vuln(purl: str, advisory: str, fixed_in: list[str], vid: str = "V0001") -> Vuln:
    """A merged vulnerability with only the fields plans read."""
    return Vuln(
        id=vid,
        purl=purl,
        advisory=advisory,
        aliases=[],
        found_by=["grype"],
        severity="high",
        scores=[],
        cvss=None,
        fixed_in=fixed_in,
        version_source="inventory",
        locations=["package-lock.json"],
        summary=None,
        evidence=["E0001"],
    )


def secret(sid: str = "K0001", at_head: bool = True) -> Secret:
    """A committed secret with no value (D8)."""
    return Secret(
        id=sid,
        rule="aws-access-token",
        tool="gitleaks",
        description="AWS",
        file="config.js",
        line=3,
        commit=None,
        date=None,
        at_head=at_head,
        test_or_docs=False,
        prefix="AKIA",
        fingerprint=None,
        entropy=None,
        tags=[],
        evidence=["E0002"],
    )


# Target version


def test_lowest_fix_equals_the_osv_known_answers() -> None:
    """Each npm-app package gets the version in tests/expected/npm-app.toml [[plans]] (OSV fixed events)."""
    osv = {
        "debug": (["2.6.8"], [["2.6.9", "3.1.0"], ["2.6.9", "3.1.0", "3.2.7", "4.3.1"]]),
        "lodash": (
            ["4.17.4"],
            [["4.17.21"], ["4.17.21"], ["4.17.11"], ["4.17.5"], ["4.17.12"], ["4.17.19"], ["4.18.0"]]
            + [["4.17.11"], ["4.17.23"]],
        ),
        "minimist": (["1.2.0"], [["0.2.1", "1.2.3"], ["1.2.6", "0.2.4"]]),
    }
    want = {p["package"]: p["to"] for p in EXP["plans"] if p["kind"] == "actionable"}
    assert {name: s5_plans.lowest_fix(v, f, KEY) for name, (v, f) in osv.items()} == want


def test_a_later_fix_in_the_same_major_means_still_affected() -> None:
    """debug 3.2.0 is inside GHSA-gxpj's 3.2.0 to 3.2.7 range: a fix in the same major later than it."""
    fixed = ["2.6.9", "3.1.0", "3.2.7", "4.3.1"]
    assert not s5_plans.fixes("3.2.0", fixed, KEY)
    assert s5_plans.fixes("3.2.7", fixed, KEY)
    assert s5_plans.fixes("4.3.1", fixed, KEY)
    assert not s5_plans.fixes("2.6.8", fixed, KEY)


def test_never_a_downgrade_and_none_when_no_version_fixes_all() -> None:
    """Candidates start at the highest installed version; no candidate fixing every advisory gives None."""
    assert s5_plans.lowest_fix(["2.0.0", "1.0.0"], [["1.0.5", "2.0.1"]], KEY) == "2.0.1"
    assert s5_plans.lowest_fix(["1.0.0"], [["1.0.5"], ["2.0.0", "1.0.9"], ["1.0.7"]], KEY) == "1.0.9"
    assert s5_plans.lowest_fix(["1.5.0"], [["1.2.0"]], KEY) is None


# Plans from s3


class Recorder(PackageType):
    """A plugin that records plan_fix calls and returns one edit (or raises, or a manual reason)."""

    name = "rec"
    purl_types = ("npm",)
    lockfiles = ("package-lock.json",)

    def __init__(self, mode: str = "edit") -> None:
        """mode: edit, manual, both (edits and a manual reason) or raise."""
        self.mode = mode
        self.calls: list[tuple[str, list[str], str]] = []

    def plan_fix(self, ctx: Any, name: str, versions: list[str], to: str) -> Fix:
        """Record the call; answer per mode."""
        self.calls.append((name, versions, to))
        if self.mode == "raise":
            raise RuntimeError("boom")
        if self.mode == "manual":
            return Fix(manual="spec is a git URL")
        if self.mode == "both":
            edit = Edit(file="package.json", kind="json_set", path=["dependencies", name], old="1", value=to)
            return Fix(edits=[edit], manual="spec is a git URL")
        return Fix(
            edits=[Edit(file="package.json", kind="json_set", path=["dependencies", name], old="1", value=to)]
        )


def build(reg: plugins.Registry, vulns: list[Vuln], secrets: list[Secret] | None = None) -> PlansResult:
    """Run s5_plans.build on in-memory s2 and s3 results."""
    res = PlansResult(status="ok")
    s3 = S3Result(status="ok", vulns=vulns, secrets=secrets or [])
    res.plans = s5_plans.build(None, reg, S2Result(status="ok"), s3, res)  # type: ignore[arg-type]
    return res


def test_one_plan_per_package_across_versions_and_advisories() -> None:
    """Two advisories on two installed versions of one package give one plan asking for one target."""
    rec = Recorder()
    res = build(
        plugins.Registry({"rec": rec}),
        [
            vuln("pkg:npm/ms@2.0.0", "GHSA-a", ["2.0.1"], "V0001"),
            vuln("pkg:npm/ms@1.0.0", "GHSA-b", ["2.1.3"], "V0002"),
            vuln("pkg:npm/qs@6.0.0", "GHSA-c", ["6.0.4"], "V0003"),
        ],
    )
    assert [(p.package, p.from_versions, p.to_version, p.targets) for p in res.plans] == [
        ("ms", ["1.0.0", "2.0.0"], "2.1.3", ["V0001", "V0002"]),
        ("qs", ["6.0.0"], "6.0.4", ["V0003"]),
    ]
    assert rec.calls == [("ms", ["1.0.0", "2.0.0"], "2.1.3"), ("qs", ["6.0.0"], "6.0.4")]
    assert [p.id for p in res.plans] == ["P0001", "P0002"] and all(p.kind == "actionable" for p in res.plans)
    assert res.plans[0].major is True and res.plans[1].major is False


def test_advisories_without_a_fix_are_listed_and_alone_give_a_manual_plan() -> None:
    """A package with fixed and unfixed advisories plans the fixed ones; with none fixed it is manual."""
    res = build(
        plugins.Registry({"rec": Recorder()}),
        [
            vuln("pkg:npm/ms@2.0.0", "GHSA-a", ["2.0.1"], "V0001"),
            vuln("pkg:npm/ms@2.0.0", "GHSA-b", [], "V0002"),
            vuln("pkg:npm/bad@1.0.0", "MAL-1", [], "V0003"),
        ],
    )
    bad, ms = res.plans
    assert (ms.kind, ms.fixes, ms.unfixed) == ("actionable", ["GHSA-a"], ["GHSA-b"])
    assert (bad.kind, bad.reason, bad.unfixed, bad.edits) == ("manual", s5_plans.NO_FIX, ["MAL-1"], [])


def test_plugin_manual_reason_failure_and_missing_plugin_give_manual_plans() -> None:
    """plan_fix asking for manual, plan_fix raising (recorded, run goes on) and no plugin all stay manual."""
    cases = (
        ("manual", "spec is a git URL"),
        ("both", "spec is a git URL"),
        ("raise", "plan_fix failed: RuntimeError: boom"),
    )
    for mode, reason in cases:
        res = build(
            plugins.Registry({"rec": Recorder(mode)}), [vuln("pkg:npm/ms@2.0.0", "GHSA-a", ["2.0.1"])]
        )
        assert [(p.kind, p.reason, p.to_version, p.edits) for p in res.plans] == [
            ("manual", reason, "2.0.1", [])
        ]
        assert [e.hook for e in res.plugin_errors] == (["plan_fix"] if mode == "raise" else [])
    res = build(plugins.Registry(), [vuln("pkg:golang/x/text@0.3.0", "GO-1", ["0.3.8"])])
    assert (
        res.plans[0].kind == "manual"
        and res.plans[0].reason == "no plugin for golang packages: no edits in v1"
    )


def test_each_secret_gets_a_manual_plan_never_an_edit() -> None:
    """Secrets are never auto-fixed (rule 8): one manual plan each; a history-only one names no file edit."""
    res = build(plugins.Registry({"rec": Recorder()}), [], [secret("K0001"), secret("K0002", at_head=False)])
    assert [(p.kind, p.targets, p.reason, p.edits, p.package) for p in res.plans] == [
        ("manual", ["K0001"], s5_plans.ROTATE_REASON, [], None),
        ("manual", ["K0002"], s5_plans.ROTATE_HISTORY_REASON, [], None),
    ]
    assert res.plans[1].notes == ["aws-access-token in config.js:3 (history only)"]


def test_plan_hash_covers_intent_and_nothing_else() -> None:
    """Same intent, same hash; a changed target version or edit value changes it; notes do not."""
    plan = build(
        plugins.Registry({"rec": Recorder()}), [vuln("pkg:npm/ms@2.0.0", "GHSA-a", ["2.0.1"])]
    ).plans[0]
    assert plan.plan_hash == s5_plans.plan_hash(plan) and len(plan.plan_hash) == 64
    base = plan.plan_hash
    assert s5_plans.plan_hash(plan.model_copy(update={"notes": ["x"], "reason": "y"})) == base
    assert s5_plans.plan_hash(plan.model_copy(update={"to_version": "2.0.2"})) != base
    edit = plan.edits[0].model_copy(update={"value": "2.0.2"})
    assert s5_plans.plan_hash(plan.model_copy(update={"edits": [edit]})) != base
    assert s5_plans.plan_hash(plan.model_copy(update={"targets": ["V0009"]})) != base


# The step on npm-app


@pytest.fixture(scope="module")
def npm_plans(tmp_path_factory: pytest.TempPathFactory) -> tuple[PlansResult, Path]:
    """npm-app through s1 to s3 (leaks off, pinned snapshot) and the plan step with the real plugins."""
    ctx = make_ctx(tmp_path_factory.mktemp("plans"), "npm-app")
    tmp = tmp_path_factory.mktemp("fetch")
    s3_risks.risks(ctx.run, no_leaks(), registry=REAL, transport=registry_transport([]), fetch_root=tmp)
    return s5_plans.plans(ctx.run, no_leaks(), REAL), ctx.run.root


def test_npm_app_plans_equal_known_answers(npm_plans: tuple[PlansResult, Path]) -> None:
    """Every npm-app package plan matches tests/expected/npm-app.toml: kind, versions, edit or reason."""
    res, _ = npm_plans
    got = {p.package: p for p in res.plans}
    assert set(got) == {p["package"] for p in EXP["plans"]}
    for want in EXP["plans"]:
        p = got[want["package"]]
        assert (p.kind, p.from_versions, p.plugin) == (want["kind"], want["from"], "npm"), p
        if want["kind"] == "actionable":
            e = want["edit"]
            assert p.to_version == want["to"] and p.major is False
            assert [(x.file, x.path, x.old, x.value) for x in p.edits] == [
                (e["file"], e["path"], e["old"], e["value"])
            ]
        else:
            assert (p.reason, p.unfixed, p.edits) == (want["reason"], want["unfixed"], [])


def test_plans_step_file_round_trips_and_records_status(npm_plans: tuple[PlansResult, Path]) -> None:
    """steps/plans.json validates as PlansResult, equals the return value, and run.json records the status."""
    res, root = npm_plans
    assert res.status == "ok" and res.counts == {"actionable": 3, "manual": 1, "major": 0, "secret": 0}
    on_disk = PlansResult.model_validate_json((root / "steps" / "plans.json").read_text(encoding="utf-8"))
    assert on_disk == res
    assert json.loads((root / "run.json").read_text(encoding="utf-8"))["steps"]["plans"] == "ok"


def test_plans_not_run_without_s3_results(tmp_path: Path) -> None:
    """A run whose s3 did not run gets no plans and status not_run, never an empty ok."""
    ctx = make_ctx(tmp_path, "npm-app")
    ctx.run.write_step("s3", S3Result(status="not_run"))
    res = s5_plans.plans(ctx.run, no_leaks(), REAL)
    assert (res.status, res.plans) == ("not_run", []) and res.notes == ["s3 status not_run: nothing to plan"]
