"""Data shapes shared across steps (pydantic); step files are validated against these at write and read."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

StepStatus = Literal["ok", "not_run", "inconclusive", "failed"]
History = Literal["full", "shallow", "none"]


class Model(BaseModel):
    """Base for every shape: unknown fields are refused."""

    model_config = ConfigDict(extra="forbid")


class Consent(Model):
    """Who agreed to analyse which target, and when (recorded before any fetch)."""

    by: str
    target: str
    at: datetime


class PluginError(Model):
    """A plugin that failed to load or a hook that raised; the run continues without it."""

    plugin: str
    hook: str
    error: str


class Snapshot(Model):
    """The analysed copy of the target: commit (None for a plain folder) and how much history it has."""

    commit: str | None
    history: History
    skipped: list[str] = []
