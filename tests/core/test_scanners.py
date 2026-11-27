"""Tests for core/scanners.py: raw output is never overwritten; our config is always passed."""

import json
from pathlib import Path

import pytest

from guardian.core import proc, scanners

OUT = Path(__file__).resolve().parents[1] / "fixtures" / "tool-output"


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


def test_gitleaks_git_mode_never_lets_the_repo_steer_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Gitleaks: our --config, --ignore-gitleaks-allow, -i our empty dir, JSON report on stdout."""
    calls = _record(monkeypatch)
    scanners.gitleaks("git", tmp_path / "scan", tmp_path / "empty", 10)
    argv, env = calls[0]
    assert argv[1:3] == ["git", str(tmp_path / "scan")] and env == {}
    assert argv[argv.index("--config") + 1] == str(scanners.CONFIG / "gitleaks.toml")
    assert "--ignore-gitleaks-allow" in argv and argv[argv.index("-i") + 1] == str(tmp_path / "empty")
    assert argv[argv.index("-r") + 1] == "-" and argv[argv.index("-f") + 1] == "json"
    assert argv[argv.index("--max-target-megabytes") + 1] == "10"
    assert argv[argv.index("--exit-code") + 1] == "0" and not any(a.startswith("--log-opts") for a in argv)


def test_gitleaks_history_cap_and_dir_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A history cap becomes --log-opts=--max-count=N; HEAD-only mode scans a directory."""
    calls = _record(monkeypatch)
    scanners.gitleaks("git", tmp_path / "scan", tmp_path / "empty", 10, max_commits=5000)
    scanners.gitleaks("dir", tmp_path / "head", tmp_path / "empty", 10)
    assert "--log-opts=--max-count=5000" in calls[0][0]
    assert calls[1][0][1:3] == ["dir", str(tmp_path / "head")]


def test_gitleaks_findings_keep_only_allow_listed_fields() -> None:
    """Recorded output reduces to the allow-list; Secret, Match, Message, Author, Email are gone."""
    raw = (OUT / "gitleaks-8.30.1" / "planted-secrets.git-nocheckout.json").read_bytes()
    found = scanners.gitleaks_findings(raw, None, lambda file, secret: True)
    assert len(found) == 6
    for leak in found:
        assert set(leak.fields) <= set(scanners.GITLEAKS_FIELDS)
        assert not {"Secret", "Match", "Message", "Author", "Email", "Fragment"} & set(leak.fields)


def test_gitleaks_findings_make_dir_mode_paths_relative(tmp_path: Path) -> None:
    """In dir mode Gitleaks prints the scan path as given; findings keep the path inside the scanned tree."""
    doc = [{"RuleID": "r", "File": str(tmp_path / "app" / "x.py"), "Secret": "s", "StartLine": 1}]
    found = scanners.gitleaks_findings(json.dumps(doc).encode(), tmp_path, lambda f, s: True)
    assert found[0].fields["File"] == "app/x.py"


def test_unknown_gitleaks_field_is_dropped() -> None:
    """A field a future Gitleaks adds is dropped by default (allow-list, D40)."""
    doc = [{"RuleID": "r", "File": "a", "Secret": "s", "NewField": "value"}]
    found = scanners.gitleaks_findings(json.dumps(doc).encode(), None, lambda f, s: True)
    assert "NewField" not in found[0].fields
