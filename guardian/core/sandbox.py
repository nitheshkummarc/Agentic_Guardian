"""Docker: doctor checks (CLI, daemon, permissions, pinned pulls) and the hardened docker run (s6, relock)."""

import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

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


# Section 9 hardening: the analysed code runs only here, never on the host.
WORK = "/work"
USER = "1000:1000"
TMPFS = "/tmp:rw,nosuid,size=1g"  # noqa: S108 - a tmpfs inside the container, not the host
# Mount sources that would hand the container the Docker daemon.
SOCKET_PARTS = ("docker.sock", "docker_engine", "/var/run/docker")
# docker run's own error (image not pulled, bad flag), not the command's.
DOCKER_RUN_ERROR = 125


@dataclass(frozen=True)
class Box:
    """One sandboxed command: tools.lock image key, argv, network on or off, folder under /work, env."""

    image: str
    argv: tuple[str, ...]
    network: bool
    workdir: str = ""
    env: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class BoxResult:
    """A sandboxed command's outcome: pass, fail or not_run, a one-line note, the log, whether it ran."""

    status: Literal["pass", "fail", "not_run"]
    note: str
    log: str = ""
    ran: bool = False
    exit_code: int | None = None


Boxer = Callable[[Box, Path, Mapping[str, Any]], BoxResult]


def docker_cmd(
    docker: Path, image: binaries.ImagePin, box: Box, work: Path, limits: Mapping[str, Any]
) -> list[str]:
    """Return the hardened docker run argv for box with work mounted at /work (DESIGN.md section 9, D46)."""
    src = str(work.resolve())
    if any(p in src.lower() for p in SOCKET_PARTS) or "," in src:
        raise ValueError(f"refusing to mount {src}")
    wd = f"{WORK}/{box.workdir}".rstrip("/") if box.workdir else WORK
    if ".." in box.workdir.split("/"):
        raise ValueError(f"workdir leaves {WORK}: {box.workdir}")
    argv = [
        str(docker),
        "run",
        "--rm",
        "--pull",
        "never",
        "--platform",
        image.platform,
        "--user",
        USER,
        "--read-only",
        "--tmpfs",
        TMPFS,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        str(limits["memory"]),
        "--cpus",
        str(limits["cpus"]),
        "--pids-limit",
        str(limits["pids"]),
        "--network",
        "bridge" if box.network else "none",
        "--mount",
        f"type=bind,source={src},target={WORK}",
        "--workdir",
        wd,
    ]
    for k, v in box.env:
        argv += ["--env", f"{k}={v}"]
    return [*argv, image.pinned_ref, *box.argv]


def run_box(
    box: Box,
    work: Path,
    limits: Mapping[str, Any],
    docker: Path | None = None,
    run: Runner = proc.run,
    images: Mapping[str, binaries.ImagePin] | None = None,
) -> BoxResult:
    """Run box in the hardened container; not_run "Docker not installed" without a docker CLI."""
    docker = docker or find_docker()
    if docker is None:
        return BoxResult("not_run", "Docker not installed")
    pins = images if images is not None else binaries.load_images()
    if box.image not in pins:
        return BoxResult("not_run", f"no pinned image {box.image} in tools.lock")
    argv = docker_cmd(docker, pins[box.image], box, work, limits)
    res = run(argv, timeout_s=float(limits["timeout_s"]), env=_docker_env())
    log = f"$ {' '.join(argv)}\n{res.stdout.decode(errors='replace')}\n{res.stderr}"
    if res.exit_code is None:
        return BoxResult(
            "fail" if res.timed_out else "not_run", res.error or "did not start", log, res.timed_out
        )
    if res.exit_code == 0:
        return BoxResult("pass", "exit 0", log, True, 0)
    if res.exit_code == DOCKER_RUN_ERROR:
        return BoxResult("not_run", f"docker could not run the container: {res.stderr.strip()[:200]}", log)
    return BoxResult("fail", f"exit {res.exit_code}", log, True, res.exit_code)
