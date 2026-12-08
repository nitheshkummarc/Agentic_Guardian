"""Relock isolation (Task 4, registry trust): .npmrc moved aside before relock, recorded, never kept."""

import json
from pathlib import Path
from typing import Any

import pytest

from guardian.core import config, sandbox
from guardian.packages.npm import sandbox as npm_sandbox

CFG = config.load()
# Generated fake; never a real token.
FAKE_TOKEN = "npm_" + "Zx9" * 12


def ctx(root: Path) -> Any:
    """A context carrying the throwaway copy and the config."""
    from types import SimpleNamespace

    return SimpleNamespace(snapshot=root, config=CFG)


def project(tmp: Path) -> Path:
    """A throwaway copy with a hostile .npmrc at the root and one in a sub-project."""
    root = tmp / "work"
    (root / "web").mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"name": "app", "dependencies": {"ms": "2.1.3"}}), encoding="utf-8"
    )
    (root / "package-lock.json").write_text("{}", encoding="utf-8")
    (root / ".npmrc").write_text(
        f"registry=https://evil.invalid/npm/\n//evil.invalid/:_authToken={FAKE_TOKEN}\n", encoding="utf-8"
    )
    (root / "web" / ".npmrc").write_text("@corp:registry=https://corp.invalid/\n", encoding="utf-8")
    return root


class SeeBox:
    """A scripted sandbox that records which .npmrc files existed in the work folder during each command."""

    def __init__(self, status: str = "pass") -> None:
        """Answer status for every command."""
        self.status, self.seen, self.boxes = status, [], []  # type: ignore[var-annotated]

    def __call__(self, box: sandbox.Box, work: Path, limits: Any) -> sandbox.BoxResult:
        """Record the visible .npmrc files and the command."""
        self.seen.append(sorted(p.relative_to(work).as_posix() for p in work.rglob(".npmrc")))
        self.boxes.append(box)
        return sandbox.BoxResult(self.status, f"scripted {self.status}", "", True, 0)  # type: ignore[arg-type]


def test_hostile_npmrc_is_moved_aside_and_recorded(tmp_path: Path) -> None:
    """No .npmrc is visible to the relock; each is a finding naming its registry host."""
    root = project(tmp_path)
    box = SeeBox()
    r = npm_sandbox.refresh_lock(ctx(root), ["package.json"], box)
    assert box.seen == [[]]
    assert r.status == "ok" and r.files == ["package-lock.json"]
    assert r.findings == [
        ".npmrc moved aside: .npmrc (registry evil.invalid)",
        ".npmrc moved aside: web/.npmrc (registry corp.invalid)",
    ]
    aside = tmp_path / "work-npmrc"
    assert (aside / ".npmrc").is_file() and (aside / "web" / ".npmrc").is_file()


def test_token_values_never_reach_the_relock_record(tmp_path: Path) -> None:
    """The planted token is in no finding, flag, note or log of the relock result."""
    root = project(tmp_path)
    r = npm_sandbox.refresh_lock(ctx(root), ["package.json"], SeeBox())
    assert FAKE_TOKEN not in r.model_dump_json()


def test_relock_uses_the_configured_registry_no_scripts_no_user_config(tmp_path: Path) -> None:
    """Relock flags: --registry from [registries], --ignore-scripts, --userconfig /dev/null; network on."""
    root = project(tmp_path)
    box = SeeBox()
    r = npm_sandbox.refresh_lock(ctx(root), ["package.json"], box)
    [b] = box.boxes
    reg = CFG["registries"]["npm"]
    assert b.argv == (
        "npm",
        "install",
        "--package-lock-only",
        "--registry",
        reg,
        "--userconfig",
        "/dev/null",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    )
    assert b.network is True and b.image == "npm" and r.flags == list(b.argv)


def test_relock_without_docker_is_not_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """No Docker: the relock is not_run with the reason, so the set is lockfile_not_prepared."""
    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    r = npm_sandbox.refresh_lock(ctx(project(tmp_path)), ["package.json"])
    assert r.status == "not_run" and r.note == "repository root: Docker not installed"


def test_relock_failure_is_failed_with_the_folder(tmp_path: Path) -> None:
    """A relock that exits non-zero is failed and names the project folder."""
    r = npm_sandbox.refresh_lock(ctx(project(tmp_path)), ["package.json"], SeeBox("fail"))
    assert r.status == "failed" and r.note == "repository root: scripted fail"


def test_test_plans_follow_package_json_scripts(tmp_path: Path) -> None:
    """npm ci scripts off; npm test only for a written test script; build when scripted; script warning."""
    root = tmp_path / "w"
    (root / "api").mkdir(parents=True)
    (root / "package.json").write_text(
        json.dumps({"scripts": {"test": 'echo "Error: no test specified" && exit 1'}}), encoding="utf-8"
    )
    (root / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/x": {"hasInstallScript": True}}}), encoding="utf-8"
    )
    (root / "api" / "package.json").write_text(
        json.dumps({"scripts": {"test": "mocha", "build": "tsc"}}), encoding="utf-8"
    )
    (root / "api" / "package-lock.json").write_text("{}", encoding="utf-8")
    by_dir = {p.workdir: p for p in npm_sandbox.test_plans(ctx(root))}
    root_plan, api_plan = by_dir[""], by_dir["api"]
    assert root_plan.install[:2] == ("npm", "ci") and "--ignore-scripts" in root_plan.install
    assert (root_plan.test, root_plan.no_test, root_plan.build) == (
        None,
        "package.json has no test script",
        None,
    )
    assert root_plan.warn == "install scripts declared by 1 of the packages; installed with scripts off"
    assert (api_plan.workdir, api_plan.test is not None, api_plan.build is not None, api_plan.warn) == (
        "api",
        True,
        True,
        None,
    )


def test_set_notes_carry_the_relock_findings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A hostile .npmrc in the repo shows in the A2 set notes, without its token, even without Docker."""
    from guardian.core import plugins
    from tests.steps.gates_helpers import client, decide, make_run, plan

    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    p = plan("P0001", "ms", "2.0.0", "2.1.3", plugin="npm")
    run = make_run(tmp_path, [p])
    npmrc = f"registry=https://evil.invalid/\n//evil.invalid/:_authToken={FAKE_TOKEN}\n"
    (run.root / "src" / ".npmrc").write_text(npmrc, encoding="utf-8")
    c = client(tmp_path, plugins.Registry({"npm": plugins.discover().plugins["npm"]}))
    decide(c, run, p)
    s = c.post(f"/runs/{run.id}/sets").json()
    assert ".npmrc moved aside: .npmrc (registry evil.invalid)" in s["notes"]
    assert FAKE_TOKEN not in (run.root / "raw" / "sets" / "A0001" / "set.json").read_text(encoding="utf-8")
    # The analysed copy keeps its file; only the throwaway set copy loses it.
    assert (run.root / "src" / ".npmrc").read_text(encoding="utf-8") == npmrc
