"""Tests for core/proc.py: no shell, clean env, empty working dir and HOME, timeout."""

import json
import os
import shutil
import sys

import pytest

from guardian.core import proc, workspace

PRINT_ENV = (
    "import json, os; "
    "print(json.dumps({'cwd': os.getcwd(), 'env': dict(os.environ), 'files': os.listdir('.')}))"
)


def test_secret_variables_are_not_inherited(monkeypatch: pytest.MonkeyPatch) -> None:
    """Variables from the parent (tokens, tool config) never reach the child."""
    monkeypatch.setenv("GITHUB_TOKEN", "fake-not-a-token")
    monkeypatch.setenv("GRYPE_DB_AUTO_UPDATE", "true")
    monkeypatch.setenv("SYFT_CONFIG", "evil.yaml")
    res = proc.run([sys.executable, "-c", PRINT_ENV], timeout_s=30)
    assert res.exit_code == 0, res.stderr
    env = json.loads(res.stdout)["env"]
    assert "GITHUB_TOKEN" not in env
    assert not any(k.upper().startswith(("GRYPE_", "SYFT_")) for k in env)


def test_extra_env_is_passed() -> None:
    """Variables the caller passes explicitly reach the child."""
    res = proc.run(
        [sys.executable, "-c", PRINT_ENV], timeout_s=30, env={"SYFT_CHECK_FOR_APP_UPDATE": "false"}
    )
    assert json.loads(res.stdout)["env"]["SYFT_CHECK_FOR_APP_UPDATE"] == "false"


def test_runs_in_empty_dir_inside_workspace_with_home_there() -> None:
    """The child starts in a fresh empty directory under the workspace, which is also HOME and XDG."""
    res = proc.run([sys.executable, "-c", PRINT_ENV], timeout_s=30)
    out = json.loads(res.stdout)
    cwd = os.path.realpath(out["cwd"])
    assert out["files"] == []
    assert cwd.startswith(os.path.realpath(workspace.ROOT))
    env = {k.upper(): v for k, v in out["env"].items()}
    for key in (
        "HOME",
        "USERPROFILE",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
    ):
        assert os.path.realpath(env[key]).startswith(cwd), key
    assert not os.path.exists(cwd), "the scratch dir is removed after the run"


def test_no_shell_interpretation() -> None:
    """Shell metacharacters in arguments are passed literally."""
    arg = "a; echo pwned && $HOME | x"
    res = proc.run([sys.executable, "-c", "import sys; print(sys.argv[1])", arg], timeout_s=30)
    assert res.stdout.decode().strip() == arg


def test_timeout_is_reported() -> None:
    """A child that runs past the timeout is killed and reported as timed out with no exit code."""
    res = proc.run([sys.executable, "-c", "import time; time.sleep(30)"], timeout_s=1)
    assert res.timed_out
    assert res.exit_code is None


def test_missing_binary_is_reported_not_raised() -> None:
    """A binary that cannot start gives exit_code None and a reason."""
    res = proc.run([str(workspace.ROOT / "no-such-binary.exe")], timeout_s=5)
    assert res.exit_code is None
    assert "could not start" in res.error


def test_stdout_kept_as_bytes() -> None:
    """stdout is kept byte for byte so raw tool output is never altered."""
    res = proc.run(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xff\\x00ok')"], timeout_s=30
    )
    assert res.stdout == b"\xff\x00ok"


def test_cleanup_failure_never_hides_the_result(monkeypatch: pytest.MonkeyPatch) -> None:
    """A scratch dir that cannot be removed still returns the child's result (B-003)."""

    real_rmtree = shutil.rmtree
    left: list[str] = []

    def stubborn_rmtree(path: str, ignore_errors: bool = False) -> None:
        """Fail like a locked or read-only scratch dir unless errors are ignored."""
        left.append(path)
        if not ignore_errors:
            raise PermissionError("scratch dir is locked")

    monkeypatch.setattr(proc.shutil, "rmtree", stubborn_rmtree)
    try:
        res = proc.run([sys.executable, "-c", "print('done')"], timeout_s=30)
    finally:
        monkeypatch.undo()
        for path in left:
            real_rmtree(path, ignore_errors=True)
    assert res.stdout.strip() == b"done"
