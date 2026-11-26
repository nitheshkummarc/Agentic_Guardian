"""Step bookkeeping and per-plugin isolation: run.json status per step; safe() for every plugin hook."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, TypeVar

from guardian.core import binaries
from guardian.core.models import PluginError, RunMeta, StepStatus
from guardian.core.workspace import Run

T = TypeVar("T")


def safe(
    plugin: str, hook: str, fn: Callable[..., T], *args: Any, default: T, **kwargs: Any
) -> tuple[T, PluginError | None]:
    """Return (fn(*args), None), or (default, PluginError) if fn raises (design rule 5)."""
    try:
        return fn(*args, **kwargs), None
    except Exception as e:  # noqa: BLE001 - one broken plugin never stops a run
        return default, PluginError(plugin=plugin, hook=hook, error=f"{type(e).__name__}: {e}")


def record_status(run: Run, step: str, status: StepStatus, target: str | None = None) -> None:
    """Create or update run.json with a step's status; the first call records target and tool versions."""
    path = run.root / "run.json"
    if path.exists():
        meta = RunMeta.model_validate_json(path.read_text(encoding="utf-8"))
    else:
        tools = {n: p.version for n, p in binaries.load_lock().items()}
        created = datetime.strptime(run.id.split("-")[0], "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        meta = RunMeta(id=run.id, target=target or "", created=created, tools=tools)
    meta.steps[step] = status
    run.write_json("run.json", meta)
