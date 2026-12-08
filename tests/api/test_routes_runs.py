"""Run API: start, list and read runs; step files as stored; SSE events; evidence, raw and reports."""

import json
import threading
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from guardian.agents import recorder
from guardian.api.app import create_app
from guardian.core import config, plugins, workspace
from guardian.core.models import S2Result

DONE = threading.Event()


def fake_runner(target: str, **kw: Any) -> tuple[workspace.Run, dict[str, str]]:
    """Stand-in for sequence.run_all: writes s2 and its events into the pre-made run."""
    run: workspace.Run = kw["run"]
    workspace.append_event(run, {"event": "step_started", "step": "s2"})
    run.write_step("s2", S2Result(status="ok", counts={"components": 3}))
    recorder.audit_event(
        run,
        {
            "event": "agent_call",
            "agent": "triage_analyst",
            "finding": "V0001",
            "status": "ok",
            "provider": "p",
            "model": "m",
        },
    )
    workspace.append_event(
        run,
        {
            "event": "step_finished",
            "step": "s2",
            "status": "ok",
            "seconds": 0.1,
            "counts": {"components": 3},
            "summary": "3 components",
            "notes": [],
        },
    )
    workspace.append_event(run, {"event": "run_finished", "status": "finished", "seconds": 0.2})
    DONE.set()
    return run, {"s2": "ok"}


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    """App on tmp runs/ with the fake runner; the worker runs in its thread pool."""
    app = create_app(tmp_path / "runs", config.load(), plugins.Registry({}), runner=fake_runner)
    DONE.clear()
    return TestClient(app, base_url="http://127.0.0.1/api")


def _start(c: TestClient, tmp_path: Path, **over: Any) -> Any:
    """POST /runs on a local folder target."""
    target = tmp_path / "repo"
    target.mkdir(exist_ok=True)
    return c.post("/runs", json={"target": str(target), "consent_by": "Owner", **over})


def test_start_run_returns_id_and_runs_in_background(client: TestClient, tmp_path: Path) -> None:
    """POST /runs answers 202 with the run id; the worker fills the run; GET /runs and /runs/{id} show it."""
    r = _start(client, tmp_path)
    assert r.status_code == 202
    rid = r.json()["id"]
    assert DONE.wait(10)
    listed = client.get("/runs").json()
    assert [x["id"] for x in listed] == [rid]
    one = client.get(f"/runs/{rid}").json()
    assert one["state"] == "finished" and one["target"] == str(tmp_path / "repo")
    assert one["steps"]["s2"]["status"] == "ok" and one["steps"]["s2"]["counts"] == {"components": 3}


def test_start_run_refuses_bad_input_before_any_folder(client: TestClient, tmp_path: Path) -> None:
    """A disallowed URL, missing path, blank name or unknown field is refused; no run folder made."""
    bad = [
        {"target": "https://evil.invalid/a/b", "consent_by": "Owner"},
        {"target": str(tmp_path / "missing"), "consent_by": "Owner"},
        {"target": str(tmp_path), "consent_by": "  "},
        {"target": str(tmp_path), "consent_by": "Owner", "approve": True},
    ]
    for body in bad:
        assert client.post("/runs", json=body).status_code == 422, body
    runs = tmp_path / "runs"
    assert not runs.exists() or not any(runs.iterdir())


def test_step_file_returned_as_stored(client: TestClient, tmp_path: Path) -> None:
    """GET /runs/{id}/steps/{step} returns steps/<step>.json byte for byte; unknown steps and ids are 404."""
    rid = _start(client, tmp_path).json()["id"]
    assert DONE.wait(10)
    stored = (tmp_path / "runs" / rid / "steps" / "s2.json").read_bytes()
    r = client.get(f"/runs/{rid}/steps/s2")
    assert r.status_code == 200 and r.content == stored
    assert client.get(f"/runs/{rid}/steps/s3").status_code == 404
    assert client.get(f"/runs/{rid}/steps/..%2Frun").status_code == 404
    # Only step names are served, not any other JSON file in steps/.
    (tmp_path / "runs" / rid / "steps" / "notes.json").write_text("{}", encoding="utf-8")
    assert client.get(f"/runs/{rid}/steps/notes").status_code == 404
    assert client.get("/runs/20991231T000000Z-ffff/steps/s2").status_code == 404
    assert client.get("/runs/..%2F..%2Fx").status_code == 404


def test_events_stream_steps_and_agent_calls_then_ends(client: TestClient, tmp_path: Path) -> None:
    """GET /runs/{id}/events streams step and agent_call events in order, closing after run_finished."""
    rid = _start(client, tmp_path).json()["id"]
    assert DONE.wait(10)
    with client.stream("GET", f"/runs/{rid}/events") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        body = "".join(r.iter_text())
    kinds = [line.split(": ", 1)[1] for line in body.splitlines() if line.startswith("event: ")]
    assert kinds == ["run_queued", "step_started", "agent_call", "step_finished", "run_finished"]
    datas = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]
    call = next(d for d in datas if d["event"] == "agent_call")
    assert call["agent"] == "triage_analyst" and call["finding"] == "V0001"


def test_run_without_events_file_reads_as_finished_from_run_json(client: TestClient, tmp_path: Path) -> None:
    """A run without events.jsonl: status from run.json, counts from step files, unreadable ones skipped."""
    run = workspace.new_run(tmp_path / "runs")
    (run.root / "run.json").write_text(
        json.dumps(
            {
                "id": run.id,
                "target": "t",
                "created": "2026-12-07T12:00:00Z",
                "steps": {"s1": "ok", "s2": "ok", "s8": "ok"},
            }
        ),
        encoding="utf-8",
    )
    run.write_step("s2", S2Result(status="ok", gaps=[]))
    (run.root / "steps" / "s8.json").write_text('{"status": "ok", "files": 3}', encoding="utf-8")
    one = client.get(f"/runs/{run.id}").json()
    assert one["state"] == "finished" and one["steps"]["s1"] == {"status": "ok"}
    # Counts and summary come from the step file through sequence.describe, as live events would carry them.
    assert one["steps"]["s2"]["counts"] == {"components": 0, "edges": 0, "gaps": 0}
    assert one["steps"]["s2"]["summary"] == "0 components, 0 edges, 0 gaps"
    assert one["steps"]["s8"] == {"status": "ok"}
    with client.stream("GET", f"/runs/{run.id}/events") as r:
        assert "event: run_finished" in "".join(r.iter_text())


def test_step_rerun_after_the_run_reads_from_run_json(client: TestClient, tmp_path: Path) -> None:
    """s6 run later by guardian step s6 changes run.json, not events: the summary shows the stored result."""
    from guardian.core.models import S6Result

    run = workspace.new_run(tmp_path / "runs")
    workspace.append_event(
        run, {"event": "step_finished", "step": "s6", "status": "not_run", "summary": "wait"}
    )
    workspace.append_event(run, {"event": "run_finished", "status": "finished"})
    meta = {"id": run.id, "target": "t", "created": "2026-12-08T00:00:00Z", "steps": {"s6": "ok"}}
    (run.root / "run.json").write_text(json.dumps(meta), encoding="utf-8")
    run.write_step("s6", S6Result(status="ok", verdict="VERIFIED", set="A0001"))
    assert client.get(f"/runs/{run.id}").json()["steps"]["s6"] == {
        "status": "ok",
        "counts": {},
        "summary": "verdict VERIFIED",
    }


def test_interrupted_run_is_named(client: TestClient, tmp_path: Path) -> None:
    """A run with events but no run_finished and no live worker reads as interrupted, never as running."""
    run = workspace.new_run(tmp_path / "runs")
    workspace.append_event(run, {"event": "step_started", "step": "s1"})
    assert client.get(f"/runs/{run.id}").json()["state"] == "interrupted"


def test_evidence_raw_and_report_files(client: TestClient, tmp_path: Path) -> None:
    """Evidence by id from evidence.jsonl; raw files inside raw/ only; report.html and report.json served."""
    run = workspace.new_run(tmp_path / "runs")
    (run.root / "evidence.jsonl").write_text(
        json.dumps({"id": "E0001", "kind": "tool", "ref": "raw/osv.json"}) + "\n", encoding="utf-8"
    )
    run.write_raw("osv.json", b'{"results": []}')
    (run.root / "run.json").write_text("{}", encoding="utf-8")  # a real file one level above raw/
    (run.root / "report.html").write_text("<html></html>", encoding="utf-8")
    (run.root / "report.json").write_text("{}", encoding="utf-8")
    assert client.get(f"/runs/{run.id}/evidence/E0001").json()["ref"] == "raw/osv.json"
    assert client.get(f"/runs/{run.id}/evidence/E0002").status_code == 404
    assert client.get(f"/runs/{run.id}/raw/osv.json").content == b'{"results": []}'
    for bad in ("..%2Frun.json", "..%2F..%2Fx", "missing.json"):
        assert client.get(f"/runs/{run.id}/raw/{bad}").status_code == 404, bad
    assert client.get(f"/runs/{run.id}/report.html").headers["content-type"].startswith("text/html")
    assert client.get(f"/runs/{run.id}/report.json").json() == {}


def test_settings_show_key_presence_never_values(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """GET /settings names each provider and whether its key is present; no key value appears in the body."""
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake_value_for_test_0001")
    c = TestClient(
        create_app(tmp_path / "runs", config.load(), plugins.Registry({})), base_url="http://127.0.0.1/api"
    )
    r = c.get("/settings")
    assert "gsk_fake_value_for_test_0001" not in r.text
    keys = {k["provider"]: k["present"] for k in r.json()["providers"]}
    assert keys["groq"] is True


def test_api_never_scores_or_approves(client: TestClient, tmp_path: Path) -> None:
    """The run routes write nothing but a new run: no score, verdict or approval route."""
    from guardian.api import routes_runs

    writes = [r for r in routes_runs.router.routes if getattr(r, "methods", set()) - {"GET", "HEAD"}]
    assert [r.path for r in writes] == ["/runs"]  # type: ignore[attr-defined]


def _s5(runs: Path, run_id: str, tokens: tuple[int, int], status: str = "ok") -> None:
    """Write a run folder with one triage call of the given tokens in steps/s5.json."""
    from guardian.core.models import AgentResult, AgentUsage, Opinion, S5Result

    call = AgentResult(
        agent="triage_analyst",
        finding="V0001",
        status=status,  # type: ignore[arg-type]
        provider="groq",
        model="m1",
        usage=AgentUsage(turns=1, tokens_in=tokens[0], tokens_out=tokens[1]),
    )
    op = Opinion(finding="V0001", score=50, kev=None, triage=call, outcome="triaged", label="AI opinion")
    run = workspace.Run(run_id, runs / run_id)
    (run.root / "steps").mkdir(parents=True)
    run.write_step("s5", S5Result(status="ok", provider="groq", model="m1", worst_case=1, opinions=[op]))


def test_tokens_today_sums_only_todays_runs_and_real_calls(tmp_path: Path) -> None:
    """Tokens per model add up over today's runs; yesterday's runs and not_run calls are left out."""
    from datetime import date

    from guardian.api.routes_runs import tokens_today

    runs = tmp_path / "runs"
    _s5(runs, "20261208T010000Z-aaaa", (100, 10))
    _s5(runs, "20261208T020000Z-bbbb", (50, 5))
    _s5(runs, "20261208T030000Z-cccc", (999, 999), status="not_run")
    _s5(runs, "20261207T230000Z-dddd", (7000, 700))
    got = tokens_today(runs, date(2026, 12, 8))
    assert got == [{"provider": "groq", "model": "m1", "calls": 2, "tokens_in": 150, "tokens_out": 15}]


def test_preflight_lists_fetches_and_sends_without_fetching(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Preflight names clone, intel and model hosts (models need a key and a call cap); refusals say why."""
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake_value_for_test_0002")
    c = TestClient(
        create_app(tmp_path / "runs", config.load(), plugins.Registry({})), base_url="http://127.0.0.1/api"
    )
    r = c.get("/preflight", params={"target": "https://github.com/o/r"})
    body = r.json()
    assert body["ok"] is True and body["kind"] == "git"
    hosts = {x["host"] for x in body["fetch"] + body["send"]}
    assert {"github.com", "www.cisa.gov", "api.first.org", "api.groq.com"} <= hosts
    assert "gsk_fake_value_for_test_0002" not in r.text
    bad = c.get("/preflight", params={"target": "https://evil.invalid/a/b"}).json()
    assert bad["ok"] is False and "evil.invalid" in bad["error"] and bad["send"] == []
    assert not (tmp_path / "runs").exists() or not any((tmp_path / "runs").iterdir())
    cfg = config.load()
    for cap in ("triage_top_n", "inspect_max", "review_max"):
        cfg["agents"][cap] = 0
    off = TestClient(
        create_app(tmp_path / "runs", cfg, plugins.Registry({})), base_url="http://127.0.0.1/api"
    )
    sends = off.get("/preflight", params={"target": "https://github.com/o/r"}).json()["send"]
    assert [x["host"] for x in sends] == ["registry.npmjs.org, pypi.org"]


def test_paths_from_the_report_function(client: TestClient, tmp_path: Path) -> None:
    """Paths run from a root to each vulnerable purl, as core/report.py computes them; 404 before s2."""
    from guardian.core.models import Component, Edge, S3Result, Vuln

    run = workspace.new_run(tmp_path / "runs")
    assert client.get(f"/runs/{run.id}/paths").status_code == 404
    comps = [
        Component(
            purl=f"pkg:npm/{n}@1.0.0",
            type="npm",
            name=n,
            version="1.0.0",
            locations=[],
            found_by=["t"],
            evidence=[],
        )
        for n in ("app", "mid", "leaf", "lone")
    ]
    edges = [
        Edge(src="pkg:npm/app@1.0.0", dst="pkg:npm/mid@1.0.0", source="t"),
        Edge(src="pkg:npm/mid@1.0.0", dst="pkg:npm/leaf@1.0.0", source="t"),
    ]
    run.write_step("s2", S2Result(status="ok", components=comps, edges=edges))
    assert client.get(f"/runs/{run.id}/paths").json() == {}
    vuln = Vuln(
        id="V0001",
        purl="pkg:npm/leaf@1.0.0",
        advisory="GHSA-x",
        aliases=[],
        found_by=["t"],
        severity="high",
        scores=[],
        cvss=None,
        fixed_in=[],
        version_source="inventory",
        locations=[],
        summary=None,
        evidence=[],
    )
    run.write_step("s3", S3Result(status="ok", vulns=[vuln]))
    chain = ["pkg:npm/app@1.0.0", "pkg:npm/mid@1.0.0", "pkg:npm/leaf@1.0.0"]
    assert client.get(f"/runs/{run.id}/paths").json() == {"pkg:npm/leaf@1.0.0": chain}
    one = client.get(f"/runs/{run.id}/paths", params={"purl": "pkg:npm/mid@1.0.0"}).json()
    assert one == {"pkg:npm/mid@1.0.0": chain[:2]}
    assert client.get(f"/runs/{run.id}/paths", params={"purl": "pkg:npm/none@1"}).json() == {
        "pkg:npm/none@1": []
    }


def test_frontend_served_with_router_fallback_and_api_kept(tmp_path: Path) -> None:
    """Built files are served, other paths get index.html, nothing outside dist leaks, /api stays JSON."""
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><div id=root>", encoding="utf-8")
    (dist / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")
    app = create_app(
        tmp_path / "runs", config.load(), plugins.Registry({}), runner=fake_runner, frontend=dist
    )
    c = TestClient(app, base_url="http://127.0.0.1")
    assert c.get("/assets/app.js").text == "console.log(1)"
    for page in ("/", "/runs/20261208T000000Z-abcd/plans", "/new"):
        r = c.get(page)
        assert r.status_code == 200 and "id=root" in r.text
    assert "outside" not in c.get("/..%2Fsecret.txt").text
    assert "outside" not in c.get("/assets/..%2F..%2Fsecret.txt").text
    assert c.get("/api/runs").json() == []
    assert c.get("/api/nothing").status_code == 404
