"""Run the pinned scanners with our configs from config/tools/ (design rule 9); Gitleaks output is reduced."""

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from guardian.core import binaries, proc, redact, workspace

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


def _grype(source: str, snapshot: Path) -> proc.ProcResult:
    """Run Grype on source (scheme:path) against the snapshot's database only; JSON on stdout."""
    args = [_exe("grype"), source, "-c", str(CONFIG / "grype.yaml"), "-o", "json", "-q"]
    return proc.run(args, timeout_s=TIMEOUT_S, env={"GRYPE_DB_CACHE_DIR": str(snapshot / "grype")})


def grype(sbom: Path, snapshot: Path) -> proc.ProcResult:
    """Run Grype on a Syft JSON SBOM against the snapshot's database only; JSON on stdout."""
    return _grype(f"sbom:{sbom}", snapshot)


def grype_purls(purls: Path, snapshot: Path) -> proc.ProcResult:
    """Run Grype on a file of purls, one per line, against the snapshot's database only (D72)."""
    return _grype(f"purl:{purls}", snapshot)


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


# DESIGN.md Task 2b allow-list (D40): every other field, and any field a later version adds, is dropped.
GITLEAKS_FIELDS = (
    "RuleID",
    "Description",
    "File",
    "StartLine",
    "EndLine",
    "StartColumn",
    "EndColumn",
    "Commit",
    "Date",
    "Tags",
    "Fingerprint",
    "Entropy",
    "Link",
)


def gitleaks(
    mode: Literal["git", "dir"], source: Path, ignore_dir: Path, max_mb: int, max_commits: int | None = None
) -> proc.ProcResult:
    """Run Gitleaks on a no-checkout clone (git) or a HEAD tree (dir); the report comes on stdout only."""
    args = [
        _exe("gitleaks"),
        mode,
        str(source),
        "--config",
        str(CONFIG / "gitleaks.toml"),
        "--ignore-gitleaks-allow",
        "-i",  # .gitleaksignore is always read from -i and the source root (D41)
        str(ignore_dir),
        "-r",
        "-",
        "-f",
        "json",
        "--no-banner",
        "--exit-code",
        "0",
        "--max-target-megabytes",
        str(max_mb),
        *([f"--log-opts=--max-count={max_commits}"] if max_commits is not None else []),
    ]
    return proc.run(args, timeout_s=TIMEOUT_S, env={})  # no GITLEAKS_CONFIG* reaches it


def gitleaks_stdin(text: str) -> proc.ProcResult:
    """Scan text on stdin with our config, gitleaks:allow ignored (R2 egress scan); report on stdout only."""
    args = [
        _exe("gitleaks"),
        "stdin",
        "--config",
        str(CONFIG / "gitleaks.toml"),
        "--ignore-gitleaks-allow",
        "-r",
        "-",
        "-f",
        "json",
        "--no-banner",
        "--exit-code",
        "0",
        "--log-level",
        "error",
    ]
    return proc.run(args, timeout_s=TIMEOUT_S, env={}, stdin=text.encode("utf-8"))


@dataclass(frozen=True)
class Leak:
    """One Gitleaks finding: allow-listed fields, vendor prefix, and whether HEAD still holds it."""

    fields: dict[str, Any]
    prefix: str | None
    at_head: bool


def gitleaks_findings(stdout: bytes, root: Path | None, at_head: Callable[[str, str], bool]) -> list[Leak]:
    """Reduce a Gitleaks JSON report; Secret is read once here (prefix, HEAD check), then dropped."""
    out = []
    for item in json.loads(stdout or b"[]"):
        fields = {k: item[k] for k in GITLEAKS_FIELDS if k in item}
        if root is not None:  # dir mode prints the scan path as given
            fields["File"] = Path(fields.get("File", "")).relative_to(root).as_posix()
        secret = item.get("Secret") or ""
        out.append(Leak(fields, redact.prefix(secret), at_head(fields.get("File", ""), secret)))
    return out
