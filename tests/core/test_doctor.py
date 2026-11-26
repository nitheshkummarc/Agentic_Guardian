"""Tests for guardian doctor: Docker daemon, permissions and pinned image pulls, failing fast."""

from collections.abc import Mapping, Sequence
from pathlib import Path

import pytest

from guardian import cli
from guardian.core import binaries, proc, sandbox

IMAGES = {
    "a": binaries.ImagePin(
        name="a", ref="docker.io/library/a:1", platform="linux/amd64", digest="sha256:" + "1" * 64
    ),
    "b": binaries.ImagePin(
        name="b", ref="docker.io/library/b:2", platform="linux/amd64", digest="sha256:" + "2" * 64
    ),
}
DOCKER = Path("docker.exe")


class FakeDocker:
    """Scripted docker CLI: answers by subcommand and records every call."""

    def __init__(self, answers: Mapping[str, tuple[int, str]]) -> None:
        """Store (exit code, stderr) per docker subcommand."""
        self.answers = answers
        self.calls: list[tuple[str, ...]] = []

    def __call__(
        self, argv: Sequence[str], *, timeout_s: float, env: Mapping[str, str] | None = None
    ) -> proc.ProcResult:
        """Return the scripted result for argv[1]."""
        self.calls.append(tuple(argv))
        code, err = self.answers.get(argv[1], (0, ""))
        return proc.ProcResult(tuple(argv), code, b"27.0.0\n" if code == 0 else b"", err, 0.1)


def test_docker_missing_fails_fast() -> None:
    """No docker binary gives one failed check with an install hint and runs nothing."""
    fake = FakeDocker({})
    checks = sandbox.docker_checks(IMAGES, docker=None, run=fake)
    assert [(c.name, c.ok) for c in checks] == [("docker", False)]
    assert "install" in checks[0].detail.lower()
    assert fake.calls == []


def test_daemon_down_stops_before_pulls() -> None:
    """A daemon that does not answer is reported and no image pull is attempted."""
    fake = FakeDocker({"version": (1, "Cannot connect to the Docker daemon at unix:///var/run/docker.sock")})
    checks = sandbox.docker_checks(IMAGES, docker=DOCKER, run=fake)
    assert [(c.name, c.ok) for c in checks] == [("docker", True), ("docker daemon", False)]
    assert "not running" in checks[1].detail
    assert all(call[1] != "pull" for call in fake.calls)


def test_permission_denied_is_named() -> None:
    """A user without rights on the Docker socket gets a permission message, not a generic failure."""
    fake = FakeDocker(
        {"version": (1, "permission denied while trying to connect to the Docker daemon socket")}
    )
    checks = sandbox.docker_checks(IMAGES, docker=DOCKER, run=fake)
    assert checks[-1].ok is False
    assert "docker group" in checks[-1].detail
    assert "not running" not in checks[-1].detail


def test_pulls_each_image_by_digest_for_its_platform() -> None:
    """Every pinned image is pulled as ref@digest with its platform; never by tag alone."""
    fake = FakeDocker({})
    checks = sandbox.docker_checks(IMAGES, docker=DOCKER, run=fake)
    assert all(c.ok for c in checks)
    pulls = [call for call in fake.calls if call[1] == "pull"]
    assert pulls == [
        (str(DOCKER), "pull", "--platform", "linux/amd64", "docker.io/library/a:1@sha256:" + "1" * 64),
        (str(DOCKER), "pull", "--platform", "linux/amd64", "docker.io/library/b:2@sha256:" + "2" * 64),
    ]


def test_failed_pull_is_reported() -> None:
    """A pull that fails marks that image's check failed."""
    fake = FakeDocker({"pull": (1, "manifest unknown")})
    checks = sandbox.docker_checks(IMAGES, docker=DOCKER, run=fake)
    failed = [c for c in checks if not c.ok]
    assert failed and all(c.name.startswith("image ") for c in failed)
    assert "manifest unknown" in failed[0].detail


def test_cli_doctor_exit_code(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """guardian doctor exits 1 and prints the failing check when any check fails, 0 when all pass."""
    ok = sandbox.Check("x", True, "fine")
    bad = sandbox.Check("docker", False, "docker not found; install Docker Desktop")
    monkeypatch.setattr(cli, "doctor_checks", lambda: [ok, bad])
    assert cli.main(["doctor"]) == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "docker not found" in out
    monkeypatch.setattr(cli, "doctor_checks", lambda: [ok])
    assert cli.main(["doctor"]) == 0


def test_cli_run_needs_consent(capsys: pytest.CaptureFixture[str]) -> None:
    """guardian run without --consent-by exits with a usage error before doing anything."""
    with pytest.raises(SystemExit) as e:
        cli.main(["run", "some-folder"])
    assert e.value.code == 2
    assert "--consent-by" in capsys.readouterr().err
