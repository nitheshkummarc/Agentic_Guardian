"""Run the pinned scanners with our configs from config/tools/ (design rule 9); output files are kept raw."""

from pathlib import Path

from guardian.core import binaries, proc, workspace

CONFIG = workspace.ROOT / "config" / "tools"
TIMEOUT_S = 900


def _exe(tool: str) -> str:
    """Return the pinned binary path; raise when setup_tools has not installed it."""
    path = binaries.find(tool)
    if path is None:
        raise FileNotFoundError(f"{tool} not installed; run scripts/setup_tools.py")
    return str(path)


def syft(src: Path, json_out: Path, cdx_out: Path) -> proc.ProcResult:
    """Run Syft on src once, writing native JSON and CycloneDX (D53); both outputs must not exist yet."""
    for out in (json_out, cdx_out):
        if out.exists():
            raise FileExistsError(f"raw output already written: {out.name}")
    args = [
        _exe("syft"),
        "scan",
        f"dir:{src}",
        "-c",
        str(CONFIG / "syft.yaml"),
        "-q",
        "-o",
        f"syft-json={json_out}",
        "-o",
        f"cyclonedx-json={cdx_out}",
    ]
    return proc.run(args, timeout_s=TIMEOUT_S, env={"SYFT_CACHE_DIR": str(workspace.cache_dir("syft"))})
