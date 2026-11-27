"""Tests for core/scanners.py: raw output is never overwritten; our config is always passed."""

from pathlib import Path

import pytest

from guardian.core import proc, scanners


def test_syft_refuses_existing_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Syft writes its own files, so an existing raw output stops the run before Syft starts (write-once)."""
    started: list[list[str]] = []
    monkeypatch.setattr(scanners.proc, "run", lambda argv, **kw: started.append(argv))
    out = tmp_path / "syft.json"
    out.write_text("{}", encoding="utf-8")
    with pytest.raises(FileExistsError):
        scanners.syft(tmp_path, out, tmp_path / "sbom.cdx.json")
    assert started == [] and out.read_text(encoding="utf-8") == "{}"


def _record(monkeypatch: pytest.MonkeyPatch) -> list[tuple[list[str], dict[str, str]]]:
    """Replace proc.run with a recorder that answers like a successful run."""
    calls: list[tuple[list[str], dict[str, str]]] = []

    def record(argv: list[str], **kw: object) -> proc.ProcResult:
        """Record the call."""
        calls.append((argv, kw["env"]))  # type: ignore[arg-type]
        return proc.ProcResult(tuple(argv), 0, b"", "", 0.0)

    monkeypatch.setattr(scanners.proc, "run", record)
    return calls


def test_syft_always_gets_our_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every Syft run passes -c config/tools/syft.yaml and a workspace cache dir (design rule 9)."""
    calls = _record(monkeypatch)
    scanners.syft(tmp_path, tmp_path / "a.json", tmp_path / "b.json")
    argv, env = calls[0]
    assert argv[argv.index("-c") + 1] == str(scanners.CONFIG / "syft.yaml")
    assert Path(env["SYFT_CACHE_DIR"]).is_relative_to(scanners.workspace.ROOT)


def test_grype_reads_the_sbom_with_our_config_and_the_snapshot_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Grype gets -c config/tools/grype.yaml, the Syft SBOM, and the snapshot's grype/ folder only."""
    calls = _record(monkeypatch)
    scanners.grype(tmp_path / "syft.json", tmp_path / "2026-11-27")
    argv, env = calls[0]
    assert argv[argv.index("-c") + 1] == str(scanners.CONFIG / "grype.yaml")
    assert f"sbom:{tmp_path / 'syft.json'}" in argv and argv[argv.index("-o") + 1] == "json"
    assert env == {"GRYPE_DB_CACHE_DIR": str(tmp_path / "2026-11-27" / "grype")}


def test_osv_runs_local_only_with_our_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """OSV-Scanner: our --config, --no-ignore, offline, no resolution, no call analysis, no download."""
    calls = _record(monkeypatch)
    scanners.osv(tmp_path / "src", tmp_path / "osv")
    argv, env = calls[0]
    assert argv[argv.index("--config") + 1] == str(scanners.CONFIG / "osv-scanner.toml")
    for flag in ("--no-ignore", "--offline-vulnerabilities", "--no-resolve"):
        assert flag in argv
    assert argv[argv.index("--no-call-analysis") + 1] == "all"
    assert "--download-offline-databases" not in argv and argv[-1] == str(tmp_path / "src")
    assert env == {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(tmp_path / "osv")}


def test_osv_downloads_only_when_asked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The download flag appears only with download=True, still local-only otherwise."""
    calls = _record(monkeypatch)
    scanners.osv(tmp_path / "src", tmp_path / "staging", download=True)
    argv, _ = calls[0]
    assert "--download-offline-databases" in argv and "--no-resolve" in argv


def test_grype_db_update_writes_into_the_given_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """grype db update uses our config and the new snapshot's folder."""
    calls = _record(monkeypatch)
    scanners.grype_db_update(tmp_path / "grype")
    argv, env = calls[0]
    assert argv[1:4] == ["db", "update", "-c"] and env == {"GRYPE_DB_CACHE_DIR": str(tmp_path / "grype")}
