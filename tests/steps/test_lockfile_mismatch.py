"""A lockfile out of sync with package.json makes npm ci fail: install fail, verdict FAILED."""

import functools
from pathlib import Path
from typing import Any

from guardian.core import proc, sandbox
from guardian.steps import s6_sandbox
from tests.steps.test_s6_sandbox import CFG, REG, approved_set


def test_lockfile_mismatch_fails_install_through_the_real_docker_command(tmp_path: Path) -> None:
    """npm ci exits 1 on a lockfile out of sync with package.json: install fail, verdict FAILED."""
    run = approved_set(tmp_path)
    calls: list[list[str]] = []

    def docker(argv: Any, **kw: Any) -> proc.ProcResult:
        """npm ci refuses the lockfile (npm's own message)."""
        calls.append(list(argv))
        err = (
            "npm error `npm ci` can only install packages when your package.json"
            " and package-lock.json are in sync."
        )
        return proc.ProcResult(tuple(argv), 1, b"", err, 1.0)

    box = functools.partial(sandbox.run_box, docker=Path("docker"), run=docker)
    res = s6_sandbox.validate(run, CFG, REG, "A0001", box)
    install = next(c for c in res.checks if c.name == "install")
    assert (install.status, install.detail, res.verdict) == ("fail", "exit 1", "FAILED")
    log = (run.root / install.log).read_text(encoding="utf-8")
    assert "can only install packages when your package.json and package-lock.json are in sync" in log
    assert calls[0][:3] == ["docker", "run", "--rm"] and "--read-only" in calls[0]
