"""s8 report: report.json and report.html from the run; every number equals steps/*.json; always runs."""

import json
import re
import tomllib
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

from guardian.core import audit, config, evidence, workspace
from guardian.core.models import Report, S2Result, S3Result, S4Result, S8Result
from guardian.steps import s2_inventory, s4_prioritise, s8_report
from tests.core.test_intel import FakeFeeds
from tests.fixtures import build
from tests.steps.test_s3_risks import NO_SOURCE, _raw, _vulns
from tests.steps.test_s4_prioritise import DAY

EXPECTED = Path(__file__).resolve().parents[1] / "expected"


def make_run(tmp_path: Path, name: str, steps: tuple[str, ...] = ("s2", "s3", "s4")) -> workspace.Run:
    """Return a run with s2 (components and edges), s3 and s4 from a fixture's recorded tool output."""
    run = workspace.new_run(tmp_path / "runs")
    store = evidence.Store(run.root / "evidence.jsonl")
    for tool in ("syft", "grype", "osv-scanner"):  # E0001..E0003, the ids the recorded records cite
        store.add("tool_output", f"raw/{tool}.json", {"tool": tool})
    audit.append(run.root / "audit.jsonl", {"event": "consent", "by": "Tester"})
    if "s2" in steps:
        parsed = s2_inventory.parse_syft(json.loads(_raw("syft", f"{name}.syft.json") or b"{}"), "E0001")
        run.write_step("s2", S2Result(status="ok", components=parsed.components, edges=parsed.edges))
    if "s3" in steps:
        vulns = _vulns(name) if name not in NO_SOURCE else []
        run.write_step("s3", S3Result(status="ok", vulns=vulns, counts={"vulns": len(vulns)}))
    if "s4" in steps:
        s4_prioritise.prioritise(
            run, config.load(), today=DAY, transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
        )
    return run


class Numbers(HTMLParser):
    """Collect the text of every element that carries a data-k key; a repeated key must show the same text."""

    def __init__(self) -> None:
        """Start with no keys."""
        super().__init__()
        self.found: dict[str, str] = {}
        self._open: list[str | None] = []
        self._text: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Remember the key of an opening element, if any, and start its text."""
        key = dict(attrs).get("data-k")
        self._open.append(key)
        if key:
            self._text[key] = ""

    def handle_endtag(self, tag: str) -> None:
        """Close the innermost element; a key seen before must carry the text it had then."""
        key = self._open.pop()
        if key:
            text = self._text.pop(key)
            assert self.found.setdefault(key, text) == text, (key, self.found[key], text)

    def handle_data(self, data: str) -> None:
        """Record text inside a keyed element."""
        if self._open and self._open[-1]:
            self._text[self._open[-1]] += data


def steps_value(root: Path, key: str) -> float:
    """Resolve a data-k key straight from steps/*.json, never through report.json."""

    def step(n: str) -> dict[str, Any]:
        """Return steps/<n>.json."""
        data: dict[str, Any] = json.loads((root / "steps" / f"{n}.json").read_text(encoding="utf-8"))
        return data

    parts = key.split(".")
    if parts[0] == "count":
        return float(step(parts[1])["counts"][parts[2]])
    if parts[0] == "len":
        return float(len(step(parts[1])[parts[2]]))
    fid, field = parts[1], parts[2]
    if field == "cvss":
        vuln = next(v for v in step("s3")["vulns"] if v["id"] == fid)
        return float(vuln["scores"][int(parts[3])]["score"])
    pri = next(p for p in step("s4")["priorities"] if p["finding"] == fid)
    if field == "factor":
        return float(next(f for f in pri["factors"] if f["name"] == parts[3])["value"])
    return float(pri[field])


@pytest.mark.parametrize("name", build.NAMES)
def test_every_number_in_report_html_equals_the_steps(tmp_path: Path, name: str) -> None:
    """s8 invariant: each keyed number in report.html equals the same number read from steps/*.json."""
    run = make_run(tmp_path, name)
    res = s8_report.report(run)
    assert res.status == "ok"
    parser = Numbers()
    parser.feed((run.root / "report.html").read_text(encoding="utf-8"))
    s3 = run.read_step("s3", S3Result)
    assert len(parser.found) >= 4 + 3 * len(
        s3.vulns
    )  # counts, plus score, confidence and factors per finding
    for key, text in parser.found.items():
        assert float(text) == steps_value(run.root, key), key


@pytest.mark.parametrize("name", build.NAMES)
def test_report_json_holds_the_step_facts_unchanged(tmp_path: Path, name: str) -> None:
    """report.json embeds each finding and priority exactly as s3 and s4 wrote them, in s4 order."""
    run = make_run(tmp_path, name)
    s8_report.report(run)
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    s3, s4 = run.read_step("s3", S3Result), run.read_step("s4", S4Result)
    assert [f.priority for f in rep.findings] == s4.priorities
    by_id = {v.id: v for v in s3.vulns}
    assert all(f.vuln == by_id[f.vuln.id] for f in rep.findings)
    assert rep.counts["s3"] == s3.counts and rep.counts["s4"] == s4.counts
    assert rep.intel == s4.intel


def test_every_cvss_score_is_shown_and_the_chosen_one_marked(tmp_path: Path) -> None:
    """Each finding lists all its CVSS scores with tool, source and version; the D57 choice is marked."""
    run = make_run(tmp_path, "npm-app")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    for v in run.read_step("s3", S3Result).vulns:
        block = _finding_block(html, v.id)
        assert block.count('class="cvss-row') == len(v.scores), v.id
        assert block.count('class="cvss-row chosen"') == (1 if v.cvss else 0), v.id
        for s in v.scores:
            assert s.source in block and (s.vector or "") in block


def test_each_factor_shows_value_grade_and_basis(tmp_path: Path) -> None:
    """Each finding shows every factor with its value, grade and basis, and the band in words."""
    run = make_run(tmp_path, "python-app")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    for p in run.read_step("s4", S4Result).priorities:
        block = _finding_block(html, p.finding)
        assert p.band.capitalize() in block
        for f in p.factors:
            assert f.grade in block and _esc(f.basis) in block


def test_dependency_path_matches_the_lockfile_edges(tmp_path: Path) -> None:
    """npm-app: a direct package's path is root > package; a missing path reads 'path unknown'."""
    exp = tomllib.loads((EXPECTED / "npm-app.toml").read_text(encoding="utf-8"))
    root = exp["roots"][0]["purl"]
    run = make_run(tmp_path, "npm-app")
    s8_report.report(run)
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    lodash = next(f for f in rep.findings if f.vuln.purl == "pkg:npm/lodash@4.17.4")
    assert lodash.path == [root, "pkg:npm/lodash@4.17.4"]  # npm-app.toml edges: root -> lodash
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert "npm-app@1.0.0 &gt; lodash@4.17.4" in _finding_block(html, lodash.vuln.id)
    assert "Dependency paths start at a package nothing in the SBOM graph depends on" in html  # B-028


def test_scanner_chosen_version_reads_as_not_confirmed_with_unknown_path(tmp_path: Path) -> None:
    """R3-5: a scanner-chosen version is shown as not confirmed installed, and its path as unknown."""
    run = make_run(tmp_path, "python-app")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    maybe = [f for f in rep.findings if f.vuln.version_source == "scanner"]
    assert maybe
    for f in maybe:
        block = _finding_block(html, f.vuln.id)
        assert '<p class="warn">Version chosen by the scanner, not confirmed installed.</p>' in block  # B-029
        assert "path unknown" in block and f.path == []


def test_evidence_ids_link_to_the_raw_output(tmp_path: Path) -> None:
    """Each finding names its evidence ids, the tool, and links to the raw file the record points at."""
    run = make_run(tmp_path, "npm-app")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    store = evidence.Store(run.root / "evidence.jsonl")
    for v in run.read_step("s3", S3Result).vulns:
        block = _finding_block(html, v.id)
        for e in v.evidence:
            assert e in block and f'href="{store.get(e)["ref"]}"' in block


def test_report_is_self_contained(tmp_path: Path) -> None:
    """report.html loads nothing from outside: no script, stylesheet, font, image or frame source."""
    run = make_run(tmp_path, "maven-app")
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert not re.search(r"<script|<link|<img|<iframe|@import|url\(", html, re.I)
    assert "—" not in html  # no em dash (frontend.md)
    assert not re.search(r"purple|violet|indigo", html, re.I)


def test_advisory_text_is_escaped(tmp_path: Path) -> None:
    """Design rule 7: markup in advisory text is shown as text, never run."""
    run = make_run(tmp_path, "npm-app")
    s3 = run.read_step("s3", S3Result)
    s3.vulns[0].summary = '<script>alert(1)</script><img src="https://x.invalid/a">'
    run.write_step("s3", s3)
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_missing_steps_still_give_a_report(tmp_path: Path) -> None:
    """s8 always runs: with only s2 present, the report renders and lists s3 and s4 as not run."""
    run = make_run(tmp_path, "npm-app", steps=("s2",))
    res = s8_report.report(run)
    assert res.status == "ok"
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    status = {s.step: s.status for s in rep.steps}
    assert status["s3"] == status["s4"] == "not_run" and rep.findings == []
    assert "not run" in (run.root / "report.html").read_text(encoding="utf-8")


def test_s4_missing_keeps_findings_unscored(tmp_path: Path) -> None:
    """With s3 and no s4, every finding is listed with no score, never a made-up one."""
    run = make_run(tmp_path, "npm-app", steps=("s2", "s3"))
    s8_report.report(run)
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    assert len(rep.findings) == len(run.read_step("s3", S3Result).vulns)
    assert all(f.priority is None for f in rep.findings)
    assert "not scored" in (run.root / "report.html").read_text(encoding="utf-8")


def test_audit_chain_check_is_reported(tmp_path: Path) -> None:
    """The report states the audit chain intact, or the first broken line after tampering."""
    run = make_run(tmp_path, "npm-app")
    s8_report.report(run)
    assert (
        Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8")).audit_broken
        is None
    )
    log = run.root / "audit.jsonl"
    log.write_text(log.read_text(encoding="utf-8").replace("Tester", "Mallory"), encoding="utf-8")
    s8_report.report(run)
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    assert rep.audit_broken == 1 and "broken at line 1" in (run.root / "report.html").read_text(
        encoding="utf-8"
    )


def test_s8_writes_its_step_file_and_status(tmp_path: Path) -> None:
    """s8 writes steps/s8.json naming both files and records s8 in run.json."""
    run = make_run(tmp_path, "npm-app")
    res = s8_report.report(run)
    assert run.read_step("s8", S8Result) == res and res.files == ["report.json", "report.html"]
    assert json.loads((run.root / "run.json").read_text(encoding="utf-8"))["steps"]["s8"] == "ok"


def test_unknown_factors_are_flagged_in_words(tmp_path: Path) -> None:
    """The report says how many findings score reachability and exposure from priors, from the data."""
    run = make_run(tmp_path, "npm-app")
    s4 = run.read_step("s4", S4Result)
    reach = next(f for f in s4.priorities[0].factors if f.name == "reachability")
    reach.grade, reach.value = "heuristic", 1.0  # one finding with a known level (B-029)
    run.write_step("s4", s4)
    s8_report.report(run)
    n = sum(any(f.grade == "unknown" and f.name == "reachability" for f in p.factors) for p in s4.priorities)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    assert f"Reachability is unknown for {n} of {len(s4.priorities)} findings" in html


def test_override_shows_the_final_score_and_the_raw_one(tmp_path: Path) -> None:
    """A floored finding shows its final score as the score and the raw score beside it, both equal to s4."""
    run = make_run(tmp_path, "npm-app")
    s4 = run.read_step("s4", S4Result)
    p = s4.priorities[0]
    p.raw_score, p.score, p.overrides = 45.5, 65.0, ["kev_unknown_floor"]  # B-029: no fixture has an override
    run.write_step("s4", s4)
    s8_report.report(run)
    parser = Numbers()
    parser.feed((run.root / "report.html").read_text(encoding="utf-8"))
    assert float(parser.found[f"f.{p.finding}.score"]) == 65.0
    assert float(parser.found[f"f.{p.finding}.raw_score"]) == 45.5


def test_missing_evidence_record_is_named_not_fatal(tmp_path: Path) -> None:
    """A cited evidence id absent from evidence.jsonl is shown as missing; the report still renders."""
    run = make_run(tmp_path, "npm-app")
    s3 = run.read_step("s3", S3Result)
    s3.vulns[0].evidence = ["E9999"]
    run.write_step("s3", s3)
    assert s8_report.report(run).status == "ok"
    rep = Report.model_validate_json((run.root / "report.json").read_text(encoding="utf-8"))
    assert rep.evidence["E9999"].kind is None
    assert "E9999: record missing" in (run.root / "report.html").read_text(encoding="utf-8")


def _finding_block(html: str, fid: str) -> str:
    """Return the HTML of one finding's section, by its id attribute."""
    start = html.index(f'id="{fid}"')
    end = html.find('<section class="finding"', start + 1)
    return html[start : end if end > 0 else len(html)]


def _esc(text: str) -> str:
    """Escape text as the report does."""
    import html

    return html.escape(text)


def test_secrets_section_shows_where_rule_and_prefix_only(tmp_path: Path) -> None:
    """Each secret shows file, line, rule, HEAD or history, prefix and score; numbers equal steps/*.json."""
    from guardian.core.models import Secret

    run = make_run(tmp_path, "npm-app", steps=("s2", "s3"))
    s3 = run.read_step("s3", S3Result)
    s3.secrets = [
        Secret(
            id="K0001",
            rule="github-pat",
            tool="gitleaks",
            description="GitHub PAT",
            file=".env",
            line=1,
            commit="abc1234",
            date=None,
            at_head=False,
            test_or_docs=False,
            prefix="ghp_",
            fingerprint=None,
            entropy=4.1,
            tags=[],
            evidence=["E0003"],
        )
    ]
    run.write_step("s3", s3)
    s4_prioritise.prioritise(
        run, config.load(), today=DAY, transport=FakeFeeds().transport(), intel_root=tmp_path / "intel"
    )
    s8_report.report(run)
    html = (run.root / "report.html").read_text(encoding="utf-8")
    block = _finding_block(html, "K0001")
    assert ".env" in block and "github-pat" in block and "ghp_" in block and "history only" in block
    parser = Numbers()
    parser.feed(html)
    assert "f.K0001.score" in parser.found
    for key, text in parser.found.items():
        assert float(text) == steps_value(run.root, key), key


def test_number_check_reads_a_repeated_key_per_element() -> None:
    """B-073: a key shown twice with the same number reads once; with different numbers the check fails."""
    same = Numbers()
    same.feed('<p><span data-k="len.s5.reviews">3</span> and <span data-k="len.s5.reviews">3</span></p>')
    assert same.found == {"len.s5.reviews": "3"}
    with pytest.raises(AssertionError):
        Numbers().feed('<span data-k="len.s5.reviews">3</span><span data-k="len.s5.reviews">4</span>')
