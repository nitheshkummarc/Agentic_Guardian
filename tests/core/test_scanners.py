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


def test_syft_always_gets_our_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Every Syft run passes -c config/tools/syft.yaml and a workspace cache dir (design rule 9)."""
    calls: list[tuple[list[str], dict[str, str]]] = []

    def record(argv: list[str], **kw: object) -> proc.ProcResult:
        """Record the call and answer like a successful run."""
        calls.append((argv, kw["env"]))  # type: ignore[arg-type]
        return proc.ProcResult(tuple(argv), 0, b"", "", 0.0)

    monkeypatch.setattr(scanners.proc, "run", record)
    scanners.syft(tmp_path, tmp_path / "a.json", tmp_path / "b.json")
    argv, env = calls[0]
    assert argv[argv.index("-c") + 1] == str(scanners.CONFIG / "syft.yaml")
    assert Path(env["SYFT_CACHE_DIR"]).is_relative_to(scanners.workspace.ROOT)
