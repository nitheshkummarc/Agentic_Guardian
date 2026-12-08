"""The shared step sequence: step order, one event per step start and finish, s8 after a failing step."""

from pathlib import Path
from typing import Any

import pytest

from guardian.core import config, workspace
from guardian.core.models import RunMeta
from guardian.steps import s2_inventory, s5_investigate, sequence
from tests.fixtures import build
from tests.steps.test_invariants import cached_snapshot, scan_config


@pytest.fixture
def agents_off(monkeypatch: pytest.MonkeyPatch) -> None:
    """No model in tests: s5 records not_run instead of calling a provider."""
    monkeypatch.setattr(s5_investigate, "default_model", lambda cfg, *a, **k: (None, "agents off in test"))


def _finished(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Return step name to its step_finished event."""
    return {e["step"]: e for e in events if e["event"] == "step_finished"}


@pytest.mark.skipif(cached_snapshot() is None, reason="no cached database snapshot")
def test_run_all_events_follow_step_order_and_match_run_json(tmp_path: Path, agents_off: None) -> None:
    """Steps start then finish in s1..s8 order; statuses equal run.json; the run ends finished."""
    repo = build.build("npm-app", tmp_path / "fx")
    seen: list[dict[str, Any]] = []
    run, statuses = sequence.run_all(
        str(repo), consent_by="Tester", cfg=scan_config(), runs_dir=tmp_path / "runs", emit=seen.append
    )
    events = workspace.read_events(run.root)
    assert events == seen
    order = [(e["event"], e.get("step")) for e in events]
    expected = [(kind, s) for s in sequence.STEPS for kind in ("step_started", "step_finished")]
    assert order == [*expected, ("run_finished", None)]
    meta = RunMeta.model_validate_json((run.root / "run.json").read_text(encoding="utf-8"))
    for step, e in _finished(events).items():
        assert e["status"] == meta.steps[step] == statuses[step], step
        assert e["seconds"] >= 0
    assert events[-1]["status"] == "finished"
    s2 = _finished(events)["s2"]["counts"]
    assert s2["components"] > 0 and s2["edges"] > 0


def test_failing_step_skips_to_report(
    tmp_path: Path, agents_off: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A raising step is failed with its error; later steps not_run; s8 still runs; run ends failed."""

    def boom(*a: Any, **k: Any) -> None:
        """Stand-in s2 that crashes."""
        raise RuntimeError("inventory exploded")

    monkeypatch.setattr(s2_inventory, "inventory", boom)
    repo = build.build("npm-app", tmp_path / "fx")
    run, statuses = sequence.run_all(
        str(repo), consent_by="Tester", cfg=config.load(), runs_dir=tmp_path / "runs"
    )
    done = _finished(workspace.read_events(run.root))
    assert done["s1"]["status"] == "ok"
    assert done["s2"]["status"] == "failed" and "inventory exploded" in done["s2"]["summary"]
    for step in ("s3", "s4", "plans", "s5", "s6"):
        assert done[step]["status"] == "not_run" and done[step]["summary"] == "skipped: s2 failed", step
    assert done["s8"]["summary"] != "skipped: s2 failed" and statuses["s8"] == "ok"
    assert statuses["s2"] == "failed"
    meta = RunMeta.model_validate_json((run.root / "run.json").read_text(encoding="utf-8"))
    assert meta.steps["s2"] == "failed" and meta.steps["s3"] == "not_run"
    last = workspace.read_events(run.root)[-1]
    assert last["event"] == "run_finished" and last["status"] == "failed"


def test_bad_target_refused_before_any_run_folder(tmp_path: Path) -> None:
    """A target that is not a folder, zip or allowed git URL raises before runs/ gets a folder."""
    with pytest.raises((FileNotFoundError, ValueError)):
        sequence.run_all(
            "https://evil.invalid/a/b", consent_by="Tester", cfg=config.load(), runs_dir=tmp_path / "runs"
        )
    assert not (tmp_path / "runs").exists() or not any((tmp_path / "runs").iterdir())


def test_read_events_empty_for_run_without_file(tmp_path: Path) -> None:
    """A run made before events.jsonl existed reads as no events."""
    assert workspace.read_events(tmp_path) == []
