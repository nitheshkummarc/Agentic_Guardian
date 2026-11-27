"""s3 leaks: Gitleaks the repo cannot steer, rules/files.py, allow-listed raw output, HEAD or history."""

import json
from pathlib import Path
from typing import Any

import pytest

from guardian.core import config, evidence, plugins, proc, scanners
from guardian.core.models import Secret
from guardian.steps import s1_intake, s3_risks
from tests.fixtures import build

EXPECTED = Path(__file__).resolve().parents[1] / "expected"


def leaks_cfg(**over: Any) -> dict[str, Any]:
    """Return the default config with [leaks] keys replaced."""
    cfg = config.load()
    cfg["leaks"].update(over)
    return cfg


def make_run(tmp_path: Path, name: str) -> Any:
    """Build a fixture and run s1 on it; return the run."""
    repo = build.build(name, tmp_path / "fixtures" / name)
    run, _ = s1_intake.intake(
        str(repo),
        consent_by="Tester",
        cfg=config.load(),
        runs_dir=tmp_path / "runs",
        registry=plugins.discover(),
    )
    return run


def run_leaks(run: Any, cfg: dict[str, Any]) -> tuple[str, list[Secret], list[Any], list[str]]:
    """Run the leaks part of s3 on run."""
    return s3_risks.leaks(run, cfg, evidence.Store(run.root / "evidence.jsonl"))


def secrets_of(name: str) -> list[dict[str, Any]]:
    """Return the planted [[secrets]] of a fixture's known answers."""
    return build.expected(name).get("secrets", [])


def test_planted_file_secrets_are_all_found_with_where(tmp_path: Path) -> None:
    """planted-secrets: each secret planted in a file is found once, at its file and line, HEAD or history."""
    run = make_run(tmp_path, "planted-secrets")
    status, secrets, scans, notes = run_leaks(run, leaks_cfg())
    assert status == "ok", notes
    got = {(s.rule, s.file, s.line): s for s in secrets if s.tool == "gitleaks"}
    for exp in secrets_of("planted-secrets"):
        if not exp["file"]:
            continue  # commit message: Gitleaks does not scan messages (SAFETY.md)
        s = got[(exp["rule"], exp["file"], exp["line"])]
        assert s.at_head is (not exp["where"].startswith("history only")), exp["file"]
        assert s.test_or_docs is ("test file" in exp["where"]), exp["file"]
    assert len(got) == sum(1 for e in secrets_of("planted-secrets") if e["file"])


def test_commit_message_secret_is_a_known_gap(tmp_path: Path) -> None:
    """The secret planted only in a commit message is not reported (Gitleaks scans patches, SAFETY.md)."""
    run = make_run(tmp_path, "planted-secrets")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    assert all(s.file for s in secrets)


def test_file_rules_add_env_and_key_files_and_skip_lines_gitleaks_found(tmp_path: Path) -> None:
    """rules/files.py adds the committed .env and the history-only key file; Dockerfile and workflow lines
    already found by Gitleaks are not reported twice."""
    run = make_run(tmp_path, "planted-secrets")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    rules = {(s.rule, s.file, s.at_head) for s in secrets if s.tool == "rules"}
    assert rules == {("env-file", ".env", True), ("key-file", "deploy/id_rsa", False)}
    lines = [(s.file, s.line) for s in secrets if s.line is not None]
    assert len(lines) == len(set(lines))


def test_secret_values_reduce_to_vendor_prefixes(tmp_path: Path) -> None:
    """Each Gitleaks secret keeps only its vendor prefix, from the real planted values."""
    run = make_run(tmp_path, "planted-secrets")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    prefixes = {s.rule: s.prefix for s in secrets if s.tool == "gitleaks"}
    assert prefixes == {
        "aws-access-token": "AKIA",
        "github-pat": "ghp_",
        "slack-bot-token": "xoxb-",
        "private-key": "-----BEGIN",
    }


def test_raw_gitleaks_output_holds_only_allow_listed_fields(tmp_path: Path) -> None:
    """raw/gitleaks.json is the reduced report: allow-listed fields only, evidence hash matching the file."""
    run = make_run(tmp_path, "planted-secrets")
    _, secrets, scans, _ = run_leaks(run, leaks_cfg())
    raw = json.loads((run.root / "raw" / "gitleaks.json").read_text(encoding="utf-8"))
    assert raw and all(set(f) <= set(scanners.GITLEAKS_FIELDS) for f in raw)
    store = evidence.Store(run.root / "evidence.jsonl")
    rec = store.get(scans[0].evidence)
    assert rec["data"]["sha256"] == evidence.sha256(run.root / "raw" / "gitleaks.json")
    assert all(store.get(e)["kind"] == "secret_match" for s in secrets for e in s.evidence)


def test_hostile_configs_hide_no_secret(tmp_path: Path) -> None:
    """hostile-config: .gitleaks.toml, .gitleaksignore and gitleaks:allow hide none of the 3 secrets."""
    run = make_run(tmp_path, "hostile-config")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    got = {(s.rule, s.file, s.line) for s in secrets if s.tool == "gitleaks"}
    assert {(e["rule"], e["file"], e["line"]) for e in secrets_of("hostile-config")} <= got


def test_capped_history_still_scans_head(tmp_path: Path) -> None:
    """With history capped below the commit count, secrets at HEAD are still found (HEAD scan) and noted."""
    run = make_run(tmp_path, "planted-secrets")
    status, secrets, scans, notes = run_leaks(run, leaks_cfg(max_history_commits=1))
    head = {
        (e["rule"], e["file"])
        for e in secrets_of("planted-secrets")
        if e["file"] and "history" not in e["where"]
    }
    assert head <= {(s.rule, s.file) for s in secrets if s.tool == "gitleaks"}
    assert status == "ok" and any("history capped" in n for n in notes) and len(scans) == 2


def test_head_only_mode_reports_history_not_scanned(tmp_path: Path) -> None:
    """scan_history false: HEAD only, the history-only key is not found by Gitleaks, and the gap is noted."""
    run = make_run(tmp_path, "planted-secrets")
    status, secrets, scans, notes = run_leaks(run, leaks_cfg(scan_history=False))
    assert status == "ok" and any("history not scanned" in n for n in notes)
    assert ("private-key", "deploy/id_rsa") not in {(s.rule, s.file) for s in secrets if s.tool == "gitleaks"}
    assert [s.note for s in scans] == ["dir mode, HEAD only"]


def test_head_scan_never_reads_the_repo_gitleaksignore(tmp_path: Path) -> None:
    """HEAD-only mode finds a token a committed .gitleaksignore lists for the snapshot and the scan tree."""
    run = make_run(tmp_path, "hostile-config")
    src = run.root / "src"
    empty = tmp_path / "empty"
    empty.mkdir()
    # Dir-mode fingerprints use the scan path as given (SAFETY.md): list the token for each tree.
    res = scanners.gitleaks("dir", src, empty, 10)
    fp = next(f["Fingerprint"] for f in json.loads(res.stdout) if f["RuleID"] == "github-pat")
    head = run.root / "work" / "leaks" / "head"
    entries = [fp, fp.replace(src.as_posix(), head.as_posix())]  # Gitleaks prints forward slashes
    (src / ".gitleaksignore").write_text("\n".join(entries) + "\n", encoding="utf-8")
    build._git(src, "add", ".gitleaksignore")
    build._git(src, "commit", "-q", "-m", "ignore list")  # B-030
    _, secrets, _, _ = run_leaks(run, leaks_cfg(scan_history=False))
    assert ("github-pat", "app/config.py", 3) in {(s.rule, s.file, s.line) for s in secrets}


def test_secret_removed_from_a_file_still_at_head_is_history_only(tmp_path: Path) -> None:
    """A secret whose line was later replaced is history only, although its file is still at HEAD (B-030)."""
    run = make_run(tmp_path, "planted-secrets")
    src = run.root / "src"
    (src / "app" / "settings.py").write_text("AWS_KEY = None\n", encoding="utf-8")
    build._git(src, "commit", "-q", "-am", "drop key")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    aws = next(s for s in secrets if s.rule == "aws-access-token")
    assert aws.file == "app/settings.py" and aws.at_head is False


def test_scan_clones_are_removed(tmp_path: Path) -> None:
    """The scan clone and HEAD tree are deleted after the scan; only the analysed copy stays."""
    run = make_run(tmp_path, "planted-secrets")
    run_leaks(run, leaks_cfg(max_history_commits=1))
    assert not (run.root / "work" / "leaks").exists()


def test_leaks_off_is_not_run(tmp_path: Path) -> None:
    """[leaks] enabled false: not_run with a note, no Gitleaks call, no raw file."""
    run = make_run(tmp_path, "planted-secrets")
    status, secrets, scans, notes = run_leaks(run, leaks_cfg(enabled=False))
    assert (status, secrets, scans) == ("not_run", [], []) and notes
    assert not (run.root / "raw" / "gitleaks.json").exists()


def test_gitleaks_failure_is_failed_with_its_exit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A Gitleaks error exit is failed, never an empty ok."""
    run = make_run(tmp_path, "planted-secrets")
    monkeypatch.setattr(
        s3_risks.scanners, "gitleaks", lambda *a, **k: proc.ProcResult((), 2, b"", "bad flag", 0.0)
    )
    status, secrets, scans, notes = run_leaks(run, leaks_cfg())
    assert status == "failed" and scans[0].status == "failed" and "exit 2" in (scans[0].note or "")


def test_leak_status_counts_in_the_s3_status(tmp_path: Path) -> None:
    """risks(): vulnerabilities not scanned but leaks ok is inconclusive, never not_run or ok (B-030)."""
    from guardian.core.models import S2Result

    run = make_run(tmp_path, "planted-secrets")
    run.write_step("s2", S2Result(status="not_run"))
    res = s3_risks.risks(run, leaks_cfg())
    assert res.status == "inconclusive" and res.secrets and res.counts["secrets"] == len(res.secrets)


def test_ids_are_sequential(tmp_path: Path) -> None:
    """Secret ids are K0001, K0002, ... in file and line order."""
    run = make_run(tmp_path, "planted-secrets")
    _, secrets, _, _ = run_leaks(run, leaks_cfg())
    assert [s.id for s in secrets] == [f"K{i:04d}" for i in range(1, len(secrets) + 1)]
    assert [(s.file, s.line or 0, s.rule) for s in secrets] == sorted(
        (s.file, s.line or 0, s.rule) for s in secrets
    )
