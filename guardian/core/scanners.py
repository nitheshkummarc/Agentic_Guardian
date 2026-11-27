"""Run the pinned scanners with our configs from config/tools/ (design rule 9); output files are kept raw."""

from pathlib import Path

from guardian.core import binaries, proc, workspace

CONFIG = workspace.ROOT / "config" / "tools"
TIMEOUT_S = 900
DB_TIMEOUT_S = 3600  # the Grype database is 3.6 GB
# B-020: resolution queries deps.dev and registries (D4, D20); B-021: Go call analysis runs the Go toolchain.
OSV_LOCAL_ONLY = ("--no-resolve", "--no-call-analysis", "all")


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


def grype(sbom: Path, snapshot: Path) -> proc.ProcResult:
    """Run Grype on a Syft JSON SBOM against the snapshot's database only; JSON on stdout."""
    args = [_exe("grype"), f"sbom:{sbom}", "-c", str(CONFIG / "grype.yaml"), "-o", "json", "-q"]
    return proc.run(args, timeout_s=TIMEOUT_S, env={"GRYPE_DB_CACHE_DIR": str(snapshot / "grype")})


def grype_db_update(dest: Path) -> proc.ProcResult:
    """Download the current Grype database into dest (a new snapshot's grype/ folder)."""
    args = [_exe("grype"), "db", "update", "-c", str(CONFIG / "grype.yaml")]
    return proc.run(args, timeout_s=DB_TIMEOUT_S, env={"GRYPE_DB_CACHE_DIR": str(dest)})


def osv(src: Path, db_dir: Path, download: bool = False) -> proc.ProcResult:
    """Run OSV-Scanner offline on src with db_dir as its database folder; JSON on stdout."""
    args = [
        _exe("osv-scanner"),
        "scan",
        "source",
        "-r",
        "--no-ignore",  # B-007: the repo's .gitignore can hide its lockfiles
        "--offline-vulnerabilities",
        *OSV_LOCAL_ONLY,
        *(["--download-offline-databases"] if download else []),
        "--config",
        str(CONFIG / "osv-scanner.toml"),
        "--format",
        "json",
        str(src),
    ]
    timeout = DB_TIMEOUT_S if download else TIMEOUT_S
    return proc.run(args, timeout_s=timeout, env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(db_dir)})
