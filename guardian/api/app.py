"""FastAPI app for local use: the Gate A routes, bound to one runs folder, config and plugin registry."""

from pathlib import Path
from typing import Any

from fastapi import FastAPI
from starlette.middleware.trustedhost import TrustedHostMiddleware

from guardian.api import routes_approval
from guardian.core import config, plugins, workspace

# Host header check: a page on another site cannot reach the API through DNS rebinding.
LOCAL_HOSTS = ["127.0.0.1", "localhost"]


def create_app(
    runs_dir: Path = workspace.RUNS,
    cfg: dict[str, Any] | None = None,
    registry: plugins.Registry | None = None,
) -> FastAPI:
    """Return the app serving runs_dir; config and plugins load from the defaults when not given."""
    cfg = cfg if cfg is not None else config.load()
    app = FastAPI(title="Supply Guardian", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.runs_dir = runs_dir
    app.state.cfg = cfg
    app.state.registry = registry or plugins.discover(
        enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"]
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)
    app.include_router(routes_approval.router)
    return app
