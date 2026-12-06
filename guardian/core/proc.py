"""Run a subprocess with no shell, a timeout, a clean environment and an empty working dir and HOME."""

import os
import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from guardian.core import workspace

# Only what a child needs to start; no tokens, no SYFT_*/GRYPE_* (design rule 9).
_KEEP = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "LANG", "LC_ALL")
# Home and config locations, all pointed at the empty scratch dir.
_HOME_VARS = (
    "HOME",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "TMPDIR",
)


@dataclass(frozen=True)
class ProcResult:
    """Outcome of one subprocess run: exit code (None if it never finished), raw stdout bytes, stderr text."""

    argv: tuple[str, ...]
    exit_code: int | None
    stdout: bytes
    stderr: str
    duration_s: float
    timed_out: bool = False
    error: str = ""


def clean_env(home: Path, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment: OS essentials, every home variable set to home, then extra."""
    env = {k: v for k in _KEEP if (v := os.environ.get(k)) is not None}
    env.update({k: str(home) for k in _HOME_VARS})
    env.update(extra or {})
    return env


def run(
    argv: Sequence[str], *, timeout_s: float, env: Mapping[str, str] | None = None, stdin: bytes | None = None
) -> ProcResult:
    """Run argv without a shell in a fresh empty dir under .cache/proc/ (also HOME); stdin bytes or none."""
    scratch = Path(tempfile.mkdtemp(prefix="p-", dir=workspace.cache_dir("proc")))
    start = time.monotonic()
    args = tuple(str(a) for a in argv)
    try:
        p = subprocess.run(
            args,
            cwd=scratch,
            env=clean_env(scratch, env),
            capture_output=True,
            timeout=timeout_s,
            check=False,
            input=stdin,
            stdin=None if stdin is not None else subprocess.DEVNULL,
        )
        return ProcResult(args, p.returncode, p.stdout, _text(p.stderr), _since(start))
    except subprocess.TimeoutExpired as e:
        return ProcResult(
            args,
            None,
            e.stdout or b"",
            _text(e.stderr),
            _since(start),
            timed_out=True,
            error=f"timeout after {timeout_s}s",
        )
    except OSError as e:
        return ProcResult(args, None, b"", "", _since(start), error=f"could not start: {e}")
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _text(data: bytes | None) -> str:
    """Decode stderr bytes for messages; undecodable bytes are replaced."""
    return (data or b"").decode("utf-8", errors="replace")


def _since(start: float) -> float:
    """Seconds since start, rounded to milliseconds."""
    return round(time.monotonic() - start, 3)
