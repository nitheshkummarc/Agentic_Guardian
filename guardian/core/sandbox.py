"""Docker checks for guardian doctor: CLI present, daemon reachable, user permitted, pinned images pulled."""

import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from guardian.core import binaries, proc

Runner = Callable[..., proc.ProcResult]
PULL_TIMEOUT_S = 900


@dataclass(frozen=True)
class Check:
    """One doctor check: its name, whether it passed and a one-line detail."""

    name: str
    ok: bool
    detail: str


def find_docker() -> Path | None:
    """Return the docker CLI on PATH, or None."""
    found = shutil.which("docker")
    return Path(found) if found else None


def _docker_env() -> dict[str, str]:
    """Pass DOCKER_HOST through when set, since the clean env otherwise drops how to reach the daemon."""
    return {"DOCKER_HOST": v} if (v := os.environ.get("DOCKER_HOST")) else {}


def docker_checks(
    images: Mapping[str, binaries.ImagePin], docker: Path | None, run: Runner = proc.run
) -> list[Check]:
    """Check the docker CLI, the daemon and each pinned image pull, stopping at the first blocking failure."""
    if docker is None:
        return [
            Check(
                "docker", False, "docker not found on PATH; install Docker Desktop (WSL 2) or Docker Engine"
            )
        ]
    checks = [Check("docker", True, str(docker))]
    res = run([str(docker), "version", "--format", "{{.Server.Version}}"], timeout_s=60, env=_docker_env())
    if res.exit_code != 0:
        err = res.stderr.strip() or res.error
        if "permission denied" in err.lower():
            detail = f"permission denied on the Docker daemon; add this user to the docker group: {err}"
        else:
            detail = f"Docker daemon not running or unreachable; start Docker: {err}"
        return [*checks, Check("docker daemon", False, detail[:300])]
    checks.append(Check("docker daemon", True, f"server {res.stdout.decode(errors='replace').strip()}"))
    for img in images.values():
        pull = run(
            [str(docker), "pull", "--platform", img.platform, img.pinned_ref],
            timeout_s=PULL_TIMEOUT_S,
            env=_docker_env(),
        )
        ok = pull.exit_code == 0
        detail = img.pinned_ref if ok else (pull.stderr.strip() or pull.error)[:300]
        checks.append(Check(f"image {img.name}", ok, detail))
    return checks
