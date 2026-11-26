"""Load config/guardian.toml and merge a user file over it, refusing unknown keys and wrong types."""

import tomllib
from pathlib import Path
from typing import Any

from guardian.core import workspace

DEFAULT_PATH = workspace.ROOT / "config" / "guardian.toml"
# Tables keyed by plugin name: a new ecosystem folder may add its own sub-table.
OPEN_TABLES = {"plugin_settings"}


class ConfigError(ValueError):
    """A user config key that does not exist in the defaults, or has another type."""


def load(user: Path | None = None) -> dict[str, Any]:
    """Return the defaults, with the user file's values merged in when given."""
    cfg: dict[str, Any] = tomllib.loads(DEFAULT_PATH.read_text(encoding="utf-8"))
    if user is not None:
        _merge(cfg, tomllib.loads(user.read_text(encoding="utf-8")), "")
    return cfg


def _merge(base: dict[str, Any], over: dict[str, Any], prefix: str) -> None:
    """Copy over into base key by key, checking each key exists with the same type."""
    for key, value in over.items():
        name = f"{prefix}{key}"
        if key not in base:
            if prefix.rstrip(".") in OPEN_TABLES and isinstance(value, dict):
                base[key] = value
                continue
            raise ConfigError(f"unknown config key: {name}")
        current = base[key]
        if isinstance(current, dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{name} must be a table")
            _merge(current, value, f"{name}.")
        elif not _same_type(current, value):
            raise ConfigError(f"{name} must be {type(current).__name__}, got {type(value).__name__}")
        else:
            base[key] = value


def _same_type(default: Any, value: Any) -> bool:
    """Return whether value may replace default: same type, ints allowed for floats, bools never for ints."""
    if isinstance(default, bool) or isinstance(value, bool):
        return isinstance(default, bool) and isinstance(value, bool)
    if isinstance(default, float):
        return isinstance(value, int | float)
    return isinstance(value, type(default))
