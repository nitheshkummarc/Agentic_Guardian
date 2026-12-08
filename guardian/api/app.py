"""Local FastAPI app: run and Gate A routes under /api, and the built frontend at every other path."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from guardian.api import routes_approval, routes_runs
from guardian.core import config, plugins, workspace
from guardian.steps import sequence

# Host header check: a page on another site cannot reach the API through DNS rebinding.
LOCAL_HOSTS = ["127.0.0.1", "localhost"]
# npm run build output (frontend/), served by guardian ui.
FRONTEND = Path(__file__).resolve().parents[2] / "frontend" / "dist"


def create_app(
    runs_dir: Path = workspace.RUNS,
    cfg: dict[str, Any] | None = None,
    registry: plugins.Registry | None = None,
    runner: Callable[..., Any] = sequence.run_all,
    frontend: Path | None = None,
) -> FastAPI:
    """Return the app serving runs_dir, and frontend when given; config and plugins default when not given."""
    cfg = cfg if cfg is not None else config.load()
    app = FastAPI(title="Supply Guardian", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.runs_dir = runs_dir
    app.state.cfg = cfg
    app.state.registry = registry or plugins.discover(
        enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"]
    )
    app.state.runner = runner
    # One run at a time: scanners and agent quotas are shared. Run id -> queued or running.
    app.state.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="guardian-run")
    app.state.active = {}
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)
    app.include_router(routes_runs.router, prefix="/api")
    app.include_router(routes_approval.router, prefix="/api")
    if frontend is not None:
        _serve_frontend(app, frontend)
    return app


def _serve_frontend(app: FastAPI, dist: Path) -> None:
    """Serve files from dist; any other path outside /api gets index.html so the router can handle it."""
    root = dist.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def page(path: str) -> FileResponse:
        """Return the built file at path, else index.html; unknown /api paths stay 404."""
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, "not found")
        f = (root / path).resolve()
        if path and f.is_file() and f.is_relative_to(root):
            return FileResponse(f)
        return FileResponse(root / "index.html")
