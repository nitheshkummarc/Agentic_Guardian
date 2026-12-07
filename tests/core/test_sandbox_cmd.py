"""core/sandbox.py docker command: every hardening flag (section 9, D46), no socket, pinned digests."""

from pathlib import Path
from typing import Any

import pytest

from guardian.core import binaries, config, proc, sandbox

LIMITS = config.load()["sandbox"]
IMAGES = binaries.load_images()
DOCKER = Path("docker")


def cmd(tmp: Path, network: bool = False, workdir: str = "", image: str = "npm") -> list[str]:
    """The docker argv for npm ci in tmp."""
    box = sandbox.Box(image, ("npm", "ci"), network, workdir, (("HOME", "/tmp"),))  # noqa: S108 - container path
    return sandbox.docker_cmd(DOCKER, IMAGES[image], box, tmp, LIMITS)


def pairs(argv: list[str]) -> list[tuple[str, str]]:
    """Return (flag, value) for every flag followed by a value."""
    return list(zip(argv, argv[1:], strict=False))


def test_every_hardening_flag_is_present(tmp_path: Path) -> None:
    """Non-root, read-only root, tmpfs, cap-drop ALL, no-new-privileges, [sandbox] limits, no pull, --rm."""
    argv = cmd(tmp_path)
    p = pairs(argv)
    assert argv[:3] == ["docker", "run", "--rm"]
    for flag in (
        ("--user", "1000:1000"),
        ("--cap-drop", "ALL"),
        ("--security-opt", "no-new-privileges"),
        ("--memory", str(LIMITS["memory"])),
        ("--cpus", str(LIMITS["cpus"])),
        ("--pids-limit", str(LIMITS["pids"])),
        ("--pull", "never"),
        ("--tmpfs", "/tmp:rw,nosuid,size=1g"),  # noqa: S108 - container path
        ("--platform", "linux/amd64"),
        ("--workdir", "/work"),
        ("--env", "HOME=/tmp"),
    ):
        assert flag in p, flag
    assert "--read-only" in argv


def test_image_is_pinned_by_digest_from_tools_lock(tmp_path: Path) -> None:
    """The image argument is tools.lock's ref@digest for each sandbox image, never a bare tag (D56)."""
    for name, pin in IMAGES.items():
        argv = cmd(tmp_path, image=name)
        assert pin.pinned_ref in argv and "@sha256:" in pin.pinned_ref
        assert argv[argv.index(pin.pinned_ref) + 1 :] == ["npm", "ci"]


def test_network_is_off_unless_asked(tmp_path: Path) -> None:
    """Tests run with --network none; install and relock get bridge."""
    assert ("--network", "none") in pairs(cmd(tmp_path))
    assert ("--network", "bridge") in pairs(cmd(tmp_path, network=True))


def test_only_the_work_folder_is_mounted_and_never_a_socket(tmp_path: Path) -> None:
    """One bind mount of the work folder at /work; no socket, no -v, no --privileged, no host network."""
    argv = cmd(tmp_path, network=True)
    mounts = [v for f, v in pairs(argv) if f == "--mount"]
    assert mounts == [f"type=bind,source={tmp_path.resolve()},target=/work"]
    text = " ".join(argv).lower()
    assert "docker.sock" not in text and "docker_engine" not in text
    flags = {a.split("=", 1)[0] for a in argv if a.startswith("-")}
    assert not flags & {"--privileged", "-v", "--volume", "--pid", "--ipc", "--device", "--cap-add"}
    assert ("--network", "host") not in pairs(argv)


@pytest.mark.parametrize("name", ["docker.sock", "pipe_docker_engine", "a,b"])
def test_refuses_to_mount_a_socket_or_a_path_that_breaks_mount_syntax(tmp_path: Path, name: str) -> None:
    """A work path naming the Docker socket or holding a comma is refused before any run."""
    with pytest.raises(ValueError, match="refusing to mount"):
        cmd(tmp_path / name)


def test_workdir_stays_under_work(tmp_path: Path) -> None:
    """A project folder becomes /work/<folder>; '..' is refused."""
    assert ("--workdir", "/work/packages/api") in pairs(cmd(tmp_path, workdir="packages/api"))
    with pytest.raises(ValueError, match="leaves /work"):
        cmd(tmp_path, workdir="../etc")


class FakeDocker:
    """A scripted proc.run: records argv and answers with a set exit code."""

    def __init__(self, code: int | None, timed_out: bool = False) -> None:
        """Answer every call with code (None: did not start or timed out)."""
        self.code, self.timed_out, self.calls = code, timed_out, []  # type: ignore[var-annotated]

    def __call__(self, argv: Any, **kw: Any) -> proc.ProcResult:
        """Record and answer."""
        self.calls.append((list(argv), kw))
        err = "timeout after 600s" if self.timed_out else ("could not start" if self.code is None else "")
        return proc.ProcResult(
            tuple(argv), self.code, b"out", "err", 0.1, timed_out=self.timed_out, error=err
        )


def test_no_docker_cli_is_not_run_never_a_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without a docker CLI the result is not_run "Docker not installed" and nothing is started."""
    monkeypatch.setattr(sandbox, "find_docker", lambda: None)
    fake = FakeDocker(0)
    r = sandbox.run_box(sandbox.Box("npm", ("npm", "ci"), True), tmp_path, LIMITS, run=fake)
    assert (r.status, r.note, r.ran, fake.calls) == ("not_run", "Docker not installed", False, [])


@pytest.mark.parametrize(
    ("code", "timed_out", "status", "ran"),
    [
        (0, False, "pass", True),
        (1, False, "fail", True),
        (125, False, "not_run", False),
        (None, True, "fail", True),
        (None, False, "not_run", False),
    ],
)
def test_exit_codes_map_to_check_states(
    tmp_path: Path, code: int | None, timed_out: bool, status: str, ran: bool
) -> None:
    """0 pass; command failure fail; docker run error 125 and a failed start not_run; timeout fail."""
    fake = FakeDocker(code, timed_out)
    box = sandbox.Box("npm", ("npm", "ci"), True)
    r = sandbox.run_box(box, tmp_path, LIMITS, docker=DOCKER, run=fake)
    assert (r.status, r.ran) == (status, ran)
    [(argv, kw)] = fake.calls
    assert argv == sandbox.docker_cmd(DOCKER, IMAGES["npm"], box, tmp_path, LIMITS)
    assert kw["timeout_s"] == float(LIMITS["timeout_s"])
    if ran:
        assert r.log.startswith("$ docker run --rm")
