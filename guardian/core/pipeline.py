"""Per-plugin isolation: safe() runs a plugin hook and turns any failure into a recorded PluginError."""

from collections.abc import Callable
from typing import Any, TypeVar

from guardian.core.models import PluginError

T = TypeVar("T")


def safe(
    plugin: str, hook: str, fn: Callable[..., T], *args: Any, default: T, **kwargs: Any
) -> tuple[T, PluginError | None]:
    """Return (fn(*args), None), or (default, PluginError) if fn raises (design rule 5)."""
    try:
        return fn(*args, **kwargs), None
    except Exception as e:  # noqa: BLE001 - one broken plugin never stops a run
        return default, PluginError(plugin=plugin, hook=hook, error=f"{type(e).__name__}: {e}")
