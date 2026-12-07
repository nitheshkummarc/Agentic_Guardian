"""s6: verdict rules, before/after comparison, set_hash refusal, A2 lockfile byte for byte, no Docker."""

from pathlib import Path
from typing import Any, ClassVar

import pytest

from guardian.core import config, plugins, proc, sandbox, workspace
from guardian.core.base import SandboxPlan
from guardian.core.models import DbVersions, S3Result, S6Check, S6Result, Vuln
from guardian.steps import gate_a, s3_risks, s6_sandbox
from guardian.steps.s3_risks import Record
from tests.steps.gates_helpers import FakeRelock, client, decide, make_run, plan

CFG = config.load()


# Verdict (Task 5): code, not AI


@pytest.mark.parametrize(
    ("states", "want"),
    [
        (["pass", "pass", "pass"], "VERIFIED"),
        (["pass", "warn", "pass"], "PARTIAL"),
        (["pass", "not_run"], "PARTIAL"),
        (["warn", "not_run", "fail"], "FAILED"),
        (["fail"], "FAILED"),
        ([], "PARTIAL"),
    ],
)
def test_verdict_rules(states: list[str], want: str) -> None:
    """FAILED if any check fails; PARTIAL if any is not_run or warn (or none); VERIFIED only if all pass."""
    checks = [S6Check(name=f"c{i}", status=s, detail="") for i, s in enumerate(states)]  # type: ignore[arg-type]
    assert s6_sandbox.verdict(checks) == want


def vuln(vid: str, purl: str, advisory: str, found_by: list[str], aliases: list[str] | None = None) -> Vuln:
    """A before-scan vulnerability with the fields the comparison reads."""
    return Vuln(
        id=vid,
        purl=purl,
        advisory=advisory,
        aliases=aliases or [],
        found_by=found_by,
        severity="high",
        scores=[],
        cvss=None,
        fixed_in=["2.1.3"],
        version_source="inventory",
        locations=["package-lock.json"],
        summary=None,
        evidence=["E0001"],
    )


def record(tool: str, purl: str, ids: set[str]) -> Record:
    """An after-scan record."""
    return Record(
        tool=tool,
        purl=purl,
        ids=ids,
        severity=None,
        scores=[],
        fixed_in=[],
        summary=None,
        location=None,
        excerpt={},
    )


def test_fixed_only_when_a_tool_that_reported_it_ran_after() -> None:
    """D21: gone, a reporting tool ran after: fixed; still matched: remaining; tool not run: unconfirmed."""
    before = [
        vuln("V0001", "pkg:npm/ms@2.0.0", "GHSA-a", ["grype", "osv-scanner"]),
        vuln("V0002", "pkg:npm/qs@6.0.0", "GHSA-b", ["grype"], ["CVE-1"]),
        vuln("V0003", "pkg:npm/st@0.2.4", "GHSA-c", ["osv-scanner"]),
    ]
    after = [
        record("grype", "pkg:npm/qs@6.0.2", {"CVE-1"}),
        record("grype", "pkg:npm/ms@2.1.3", {"GHSA-new"}),
    ]
    cmp = s6_sandbox.compare(before, after, {"grype"})
    assert (cmp.fixed, cmp.remaining, cmp.unconfirmed) == (["V0001"], ["V0002"], ["V0003"])
    assert cmp.new == ["pkg:npm/ms@2.1.3 GHSA-new"]


def test_purl_scan_finding_is_never_fixed_by_a_syft_rescan() -> None:
    """D72: a finding only the purl scan reported stays unconfirmed after a Grype and OSV-Scanner rescan."""
    before = [vuln("V0001", "pkg:pypi/jinja2@2.10", "GHSA-a", [s3_risks.GRYPE_PURLS])]
    cmp = s6_sandbox.compare(before, [], {s3_risks.GRYPE, s3_risks.OSV})
    assert (cmp.fixed, cmp.unconfirmed) == ([], ["V0001"])


# s6 on a real set built and approved over HTTP


class FakeNpm(FakeRelock):
    """FakeRelock plus a sandbox plan: npm ci with scripts off, then npm test."""

    name: ClassVar[str] = "fake"

    def test_plan(self, ctx: Any) -> list[SandboxPlan]:
        """One project at the root."""
        return [
            SandboxPlan(
                image="npm", install=("npm", "ci", "--ignore-scripts"), build=None, test=("npm", "test")
            )
        ]


class Box:
    """A scripted sandbox: answers each command, can rewrite the lockfile during install."""

    def __init__(self, status: str = "pass", touch_lock: bool = False) -> None:
        """status for every command; touch_lock appends a byte to package-lock.json on install."""
        self.status, self.touch_lock, self.calls = status, touch_lock, []  # type: ignore[var-annotated]

    def __call__(self, box: sandbox.Box, work: Path, limits: Any) -> sandbox.BoxResult:
        """Record the command; optionally change the lockfile."""
        self.calls.append((box.argv, box.network))
        if self.touch_lock and box.argv[:2] == ("npm", "ci"):
            (work / "package-lock.json").write_bytes((work / "package-lock.json").read_bytes() + b" ")
        # Like run_box: a command that did not run writes no log.
        ran = self.status != "not_run"
        return sandbox.BoxResult(self.status, f"scripted {self.status}", "log", ran, 0)  # type: ignore[arg-type]


def approved_set(tmp: Path, s3: S3Result | None = None) -> Any:
    """A run with one plan approved at A1, its set built (fake relock) and approved at A2, all over HTTP."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp, [p])
    run.write_step(
        "s3", s3 or S3Result(status="ok", vulns=[vuln("V0001", "pkg:npm/ms@2.0.0", "GHSA-a", ["grype"])])
    )
    c = client(tmp, plugins.Registry({"fake": FakeNpm()}))
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    r = c.post(
        f"/runs/{run.id}/sets/A0001/decision",
        json={"set_hash": s["set_hash"], "decision": "approve", "name": "Ada"},
    )
    assert r.status_code == 200, r.text
    return run


REG = plugins.Registry({"fake": FakeNpm()})


def checks(res: S6Result) -> dict[str, str]:
    """Check name to status."""
    return {c.name: c.status for c in res.checks}


def test_s6_refuses_a_set_not_approved_at_a2(tmp_path: Path) -> None:
    """A built but unapproved set: s6 is not_run and nothing runs in the sandbox."""
    p = plan("P0001", "ms", "2.0.0", "2.1.3")
    run = make_run(tmp_path, [p])
    c = client(tmp_path, REG)
    decide(c, run, p)
    c.post(f"/runs/{run.id}/sets")
    box = Box()
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    assert (res.status, res.verdict, box.calls) == ("not_run", None, []) and res.notes == [
        "set A0001 is not approved at A2"
    ]
    # A rejected set is refused the same way.
    s = gate_a.read_set(run, "A0001")
    body = {"set_hash": s.set_hash, "decision": "reject", "name": "Ada"}
    assert c.post(f"/runs/{run.id}/sets/A0001/decision", json=body).status_code == 200
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    assert (res.status, box.calls, res.notes) == ("not_run", [], ["set A0001 is not approved at A2"])


def test_s6_without_docker_is_not_run_and_partial(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No Docker: install not_run "Docker not installed", tests not_run, verdict PARTIAL, never VERIFIED."""
    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    run = approved_set(tmp_path)
    res = s6_sandbox.validate(run, CFG, REG, "A0001")
    install = next(c for c in res.checks if c.name == "install")
    assert (install.status, install.detail) == ("not_run", "Docker not installed")
    assert checks(res)["test"] == "not_run" and res.verdict == "PARTIAL" and res.status == "inconclusive"


def test_scripted_docker_and_a_clean_rescan_are_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every check passes and the targeted advisory is gone from a tool that ran after: VERIFIED."""
    run = approved_set(tmp_path)
    ok = S6Check(name="rescan", status="pass", detail="snapshot test: grype")
    monkeypatch.setattr(s6_sandbox, "rescan", lambda *a: (ok, [], {"grype"}))
    box = Box()
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    assert checks(res) == {
        "set_hash": "pass",
        "apply": "pass",
        "install": "pass",
        "test": "pass",
        "rescan": "pass",
    }
    assert (res.verdict, res.status, res.fixed) == ("VERIFIED", "ok", ["V0001"])
    assert box.calls == [(("npm", "ci", "--ignore-scripts"), True), (("npm", "test"), False)]
    assert s6_sandbox.S6Result.model_validate_json((run.root / "steps" / "s6.json").read_text()) == res


def test_a_targeted_advisory_still_reported_fails_the_rescan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan's advisory still found after the upgrade: rescan fail, verdict FAILED."""
    run = approved_set(tmp_path)
    ok = S6Check(name="rescan", status="pass", detail="")
    after = [record("grype", "pkg:npm/ms@2.1.3", {"GHSA-a"})]
    monkeypatch.setattr(s6_sandbox, "rescan", lambda *a: (ok, after, {"grype"}))
    res = s6_sandbox.validate(run, CFG, REG, "A0001", Box())
    assert checks(res)["rescan"] == "fail" and res.verdict == "FAILED" and res.remaining == ["V0001"]


def test_a_failing_install_skips_build_and_tests(tmp_path: Path) -> None:
    """Install fail: tests not_run with the reason; verdict FAILED."""
    run = approved_set(tmp_path)
    box = Box("fail")
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    test = next(c for c in res.checks if c.name == "test")
    assert (test.status, test.detail, res.verdict) == ("not_run", "install fail", "FAILED")
    assert box.calls == [(("npm", "ci", "--ignore-scripts"), True)]


def test_cli_step_s6_prints_checks_refreshes_the_report_and_exits_1_unless_verified(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """guardian step s6: checks printed, the report s6 line holds the verdict, exit 1 for PARTIAL."""
    import json

    from guardian import cli
    from guardian.core import workspace

    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    run = approved_set(tmp_path)
    monkeypatch.setattr(workspace, "RUNS", run.root.parent)
    assert cli.main(["step", "s6", "--run", run.id, "--set", "A0001"]) == 1
    out = capsys.readouterr().out
    assert out.startswith("s6 inconclusive: set A0001, verdict PARTIAL") and "set_hash  pass" in out
    rep = json.loads((run.root / "report.json").read_text(encoding="utf-8"))
    [line] = [s for s in rep["steps"] if s["step"] == "s6"]
    assert line["status"] == "inconclusive" and line["notes"][0].startswith("verdict PARTIAL")


def test_a_failed_set_retries_each_plan_alone_to_find_the_culprit(tmp_path: Path) -> None:
    """Task 5: on FAILED each plan is retried with its own lockfile; the plan that breaks install is named."""
    import json

    ms, qs = plan("P0001", "ms", "2.0.0", "2.1.3"), plan("P0002", "qs", "6.0.0", "6.0.4")
    run = make_run(tmp_path, [ms, qs])
    run.write_step("s3", S3Result(status="ok"))
    c = client(tmp_path, REG)
    decide(c, run, ms)
    decide(c, run, qs)
    s = c.post(f"/runs/{run.id}/sets").json()
    body = {"set_hash": s["set_hash"], "decision": "approve", "name": "Ada"}
    assert c.post(f"/runs/{run.id}/sets/A0001/decision", json=body).status_code == 200

    def box(b: sandbox.Box, work: Path, limits: Any) -> sandbox.BoxResult:
        """Install fails whenever qs is at 6.0.4."""
        deps = json.loads((work / "package.json").read_text(encoding="utf-8"))["dependencies"]
        ok = not (b.argv[:2] == ("npm", "ci") and deps["qs"] == "6.0.4")
        return sandbox.BoxResult("pass" if ok else "fail", "scripted", "log", True, 0 if ok else 1)

    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    # P0001 alone installs and tests clean but is not rescanned: PARTIAL, never VERIFIED.
    assert res.verdict == "FAILED" and res.retries == {"P0001": "PARTIAL", "P0002": "FAILED"}
    one = approved_set(tmp_path / "one")
    assert s6_sandbox.validate(one, CFG, REG, "A0001", Box("fail")).retries == {}


def test_rescan_hands_scanners_an_absolute_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """B-063: scanners run from an empty working dir, so rescan resolves a relative copy path first."""
    from guardian.core import dbcache, scanners

    run = approved_set(tmp_path)
    seen: list[Path] = []

    def osv(src: Path, db: Path, download: bool = False) -> proc.ProcResult:
        """Record the folder; answer as a failed run."""
        seen.append(src)
        return proc.ProcResult(("osv",), 127, b"", "", 0.0)

    def syft(src: Path, out: Path, cdx: Path) -> proc.ProcResult:
        """Record the folder; answer as a failed run."""
        seen.append(src)
        return proc.ProcResult(("syft",), 1, b"", "", 0.0)

    monkeypatch.setattr(dbcache, "verify", lambda rec, root: tmp_path)
    monkeypatch.setattr(scanners, "osv", osv)
    monkeypatch.setattr(scanners, "syft", syft)
    s3 = S3Result(status="ok", db=DbVersions(snapshot="2026-11-27", grype={}, osv={}))
    monkeypatch.chdir(tmp_path)
    check, _, ran = s6_sandbox.rescan(run, CFG, s3, Path("relative-copy"), "A0001-1")
    assert seen == [tmp_path / "relative-copy"] * 2 and all(p.is_absolute() for p in seen)
    assert (check.status, ran) == ("not_run", set())


def test_rerunning_s6_on_a_set_never_reuses_an_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B-064: two s6 runs where install never ran (no logs) still get attempts A0001-1 and A0001-2."""
    run = approved_set(tmp_path)
    tags: list[str] = []

    def rescan(run: Any, cfg: Any, s3: Any, scan_dir: Path, tag: str) -> Any:
        """Record the attempt tag; claim its write-once folder like the real rescan."""
        tags.append(tag)
        run.write_raw(f"rescan/{tag}/syft.json", b"{}")
        return S6Check(name="rescan", status="not_run", detail="scripted"), [], set()

    monkeypatch.setattr(s6_sandbox, "rescan", rescan)
    for _ in range(2):
        res = s6_sandbox.validate(run, CFG, REG, "A0001", Box("not_run"))
        assert res.verdict == "PARTIAL"
        # work/ is throwaway and may be cleaned; raw/ alone must keep attempts apart.
        workspace.remove_tree(run.root / "work")
    assert tags == ["A0001-1", "A0001-2"]
