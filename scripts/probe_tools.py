"""Phase 0 probe: run each pinned tool on each fixture; save scrubbed output to tests/fixtures/tool-output/.

Saved output has secrets back as @@NAME@@ and paths as @@FIXTURE@@, @@WORKSPACE@@, @@HOME@@.
"""

import argparse
import json
import sys
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

from guardian.core import binaries, proc, scanners, workspace
from tests.fixtures import build

CONFIG = workspace.ROOT / "config" / "tools"
OUT = workspace.ROOT / "tests" / "fixtures" / "tool-output"
PROBE = workspace.ROOT / ".cache" / "probe"


def db_dir(day: str) -> Path:
    """Return the dated database snapshot folder .cache/db/<day>/ (D20, D44)."""
    return workspace.cache_dir("db", day)


def tool_env(day: str) -> dict[str, str]:
    """Return the variables that point each tool's cache and database into the workspace."""
    return {
        "SYFT_CACHE_DIR": str(workspace.cache_dir("syft")),
        "GRYPE_DB_CACHE_DIR": str(db_dir(day) / "grype"),
        "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": str(db_dir(day) / "osv"),
    }


def run(tool: str, args: list[str], day: str, timeout_s: float = 900) -> proc.ProcResult:
    """Run a pinned tool through core/proc.py with the workspace tool env."""
    exe = binaries.find(tool)
    if exe is None:
        raise SystemExit(f"{tool} missing; run scripts/setup_tools.py")
    return proc.run([str(exe), *args], timeout_s=timeout_s, env=tool_env(day))


def scrub(text: str, fixture_root: Path | None = None) -> str:
    """Replace fake secrets with placeholders and local paths with @@FIXTURE@@, @@WORKSPACE@@, @@HOME@@."""
    for key, value in build.fake_secrets().items():
        text = text.replace(value, f"@@{key}@@")
        text = text.replace(json.dumps(value)[1:-1], f"@@{key}@@")
    pairs = []
    if fixture_root is not None:
        pairs.append((fixture_root.resolve(), "@@FIXTURE@@"))
    pairs += [(workspace.ROOT.resolve(), "@@WORKSPACE@@"), (Path.home().resolve(), "@@HOME@@")]
    for path, token in pairs:
        raw = str(path)
        # OSV-Scanner also prints paths relative to the drive root, without "D:\\" (B-012).
        driveless = raw[len(path.drive) :].lstrip(r"\/")
        forms = set()
        for base in (raw, driveless):
            forms |= {base, base.replace("\\", "/"), json.dumps(base)[1:-1], base.replace("\\", "\\\\\\\\")}
        for form in sorted(forms, key=len, reverse=True):
            text = text.replace(form, token)
    return text


def save(tool: str, name: str, text: str, fixture_root: Path | None = None) -> Path:
    """Write scrubbed output to tests/fixtures/tool-output/<tool>-<version>/<name>."""
    version = binaries.load_lock()[tool].version
    dest = OUT / f"{tool}-{version}" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(scrub(text, fixture_root), encoding="utf-8")
    return dest


def fixtures() -> dict[str, Path]:
    """Build every fixture under .cache/probe/fixtures/ and return name to path."""
    return {name: build.build(name, PROBE / "fixtures" / name) for name in build.NAMES}


def stage_db(day: str, facts: dict[str, Any]) -> None:
    """Download the Grype database and the OSV offline databases into the dated snapshot folder."""
    res = run("grype", ["db", "update", "-c", str(CONFIG / "grype.yaml")], day)
    status = run("grype", ["db", "status", "-o", "json", "-c", str(CONFIG / "grype.yaml")], day)
    facts["grype_db"] = {"update_exit": res.exit_code, "status": json.loads(status.stdout or b"{}")}
    seed = PROBE / "osv-seed"
    seed.mkdir(parents=True, exist_ok=True)
    for f in ("package-lock.json", "requirements.txt", "go.mod", "pom.xml"):
        src = next(build.REPOS.rglob(f))
        (seed / f).write_bytes(src.read_bytes())
    osv = run(
        "osv-scanner",
        [
            "scan",
            "source",
            "-r",
            "--no-ignore",
            "--offline-vulnerabilities",
            *scanners.OSV_LOCAL_ONLY,
            "--download-offline-databases",
            "--config",
            str(CONFIG / "osv-scanner.toml"),
            "--format",
            "json",
            str(seed),
        ],
        day,
    )
    facts["osv_db"] = {"download_exit": osv.exit_code, "stderr_tail": scrub(osv.stderr[-600:])}
    facts["db_sizes_bytes"] = {
        sub.name: sum(p.stat().st_size for p in sub.rglob("*") if p.is_file())
        for sub in db_dir(day).iterdir()
    }


def stage_syft(day: str, facts: dict[str, Any], repos: dict[str, Path]) -> None:
    """Run Syft on every fixture: native JSON and CycloneDX from one run (D53)."""
    raw = PROBE / "raw" / "syft"
    raw.mkdir(parents=True, exist_ok=True)
    facts["syft"] = {}
    for name, repo in repos.items():
        sj, cdx = raw / f"{name}.syft.json", raw / f"{name}.cdx.json"
        res = run(
            "syft",
            [
                "scan",
                f"dir:{repo}",
                "-c",
                str(CONFIG / "syft.yaml"),
                "-o",
                f"syft-json={sj}",
                "-o",
                f"cyclonedx-json={cdx}",
                "-q",
            ],
            day,
        )
        facts["syft"][name] = {"exit": res.exit_code, "stderr": scrub(res.stderr[-400:], repo)}
        if res.exit_code == 0:
            save("syft", f"{name}.syft.json", sj.read_text(encoding="utf-8"), repo)
            save("syft", f"{name}.cdx.json", cdx.read_text(encoding="utf-8"), repo)


def stage_grype(day: str, facts: dict[str, Any], repos: dict[str, Path]) -> None:
    """Run Grype on each fixture's Syft SBOM with our config and the dated database."""
    facts["grype"] = {}
    for name, repo in repos.items():
        sbom = PROBE / "raw" / "syft" / f"{name}.syft.json"
        res = run("grype", [f"sbom:{sbom}", "-c", str(CONFIG / "grype.yaml"), "-o", "json"], day)
        facts["grype"][name] = {"exit": res.exit_code, "stderr": scrub(res.stderr[-400:], repo)}
        if res.stdout:
            save("grype", f"{name}.grype.json", res.stdout.decode("utf-8"), repo)
    # Threat check: the repo's .grype.yaml, if loaded, hides the matches.
    hostile = repos["hostile-config"]
    sbom = PROBE / "raw" / "syft" / "hostile-config.syft.json"
    res = run("grype", [f"sbom:{sbom}", "-c", str(hostile / ".grype.yaml"), "-o", "json"], day)
    if res.stdout:
        save("grype", "hostile-config.repo-config.grype.json", res.stdout.decode("utf-8"), hostile)


def stage_osv(day: str, facts: dict[str, Any], repos: dict[str, Path]) -> None:
    """Run OSV-Scanner offline on every fixture with our --config, and once on hostile-config without it."""
    facts["osv"] = {}
    base = ["scan", "source", "-r", "--offline-vulnerabilities", *scanners.OSV_LOCAL_ONLY, "--format", "json"]
    ours = [*base, "--no-ignore", "--config", str(CONFIG / "osv-scanner.toml")]
    for name, repo in repos.items():
        res = run("osv-scanner", [*ours, str(repo)], day)
        facts["osv"][name] = {"exit": res.exit_code, "stderr": scrub(res.stderr[-400:], repo)}
        if res.stdout:
            save("osv-scanner", f"{name}.osv.json", res.stdout.decode("utf-8"), repo)
    hostile = repos["hostile-config"]
    # Threat checks: repo osv-scanner.toml (no --config), repo .gitignore (no --no-ignore).
    for variant, args in (
        ("repo-config", [*base, "--no-ignore"]),
        ("gitignore", [*base, "--config", str(CONFIG / "osv-scanner.toml")]),
    ):
        res = run("osv-scanner", [*args, str(hostile)], day)
        facts["osv"][f"hostile-config.{variant}"] = {
            "exit": res.exit_code,
            "stderr": scrub(res.stderr[-300:], hostile),
        }
        if res.stdout:  # no file when the tool wrote nothing (B-011)
            save("osv-scanner", f"hostile-config.{variant}.osv.json", res.stdout.decode("utf-8"), hostile)


def stage_gitleaks(day: str, facts: dict[str, Any], repos: dict[str, Path]) -> None:
    """Run Gitleaks in git mode on a no-checkout clone (our way) and in the ways the repo could steer it."""
    facts["gitleaks"] = {}
    empty_ignore = PROBE / "empty-ignore"
    empty_ignore.mkdir(parents=True, exist_ok=True)
    ours = [
        "--config",
        str(CONFIG / "gitleaks.toml"),
        "--ignore-gitleaks-allow",
        "-i",
        str(empty_ignore),
        "-r",
        "-",
        "-f",
        "json",
        "--no-banner",
        "--exit-code",
        "0",
    ]
    for name in ("planted-secrets", "hostile-config", "npm-app"):
        repo = repos[name]
        scan = PROBE / "scan" / name
        workspace.remove_tree(scan)
        clone = proc.run(
            ["git", "clone", "-q", "--no-checkout", "--shared", str(repo), str(scan)], timeout_s=120
        )
        variants = {
            "git-nocheckout": run("gitleaks", ["git", str(scan), *ours], day),
            "dir-checkout": run("gitleaks", ["dir", str(repo), *ours], day),
            # Threats: source-root .gitleaksignore (full checkout), gitleaks:allow (flag left out).
            "git-checkout": run("gitleaks", ["git", str(repo), *ours], day),
            "git-honour-allow": run(
                "gitleaks", ["git", str(scan), *[a for a in ours if a != "--ignore-gitleaks-allow"]], day
            ),
            "git-no-config": run(
                "gitleaks",
                ["git", str(repo), "-r", "-", "-f", "json", "--no-banner", "--exit-code", "0"],
                day,
            ),
        }
        facts["gitleaks"][name] = {
            "clone_exit": clone.exit_code,
            "checked_out_files": [p.name for p in scan.iterdir() if p.name != ".git"],
        }
        for variant, res in variants.items():
            found = json.loads(res.stdout) if res.stdout else []
            facts["gitleaks"][name][variant] = {
                "exit": res.exit_code,
                "findings": len(found),
                "rules": sorted({f["RuleID"] for f in found}),
                "fields": sorted({k for f in found for k in f}),
                "stderr": scrub(res.stderr[-300:], repo),
            }
            if res.stdout:
                save("gitleaks", f"{name}.{variant}.json", res.stdout.decode("utf-8"), repo)


FixtureStage = Callable[[str, dict[str, Any], dict[str, Path]], None]
FIXTURE_STAGES: dict[str, FixtureStage] = {
    "syft": stage_syft,
    "grype": stage_grype,
    "osv": stage_osv,
    "gitleaks": stage_gitleaks,
}
STAGES = ("db", *FIXTURE_STAGES)


# Gitleaks fields kept for the target run (DESIGN.md Task 2b allow-list); Secret, Match, Message dropped.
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


def probe_target(url: str, ref: str, day: str, out: Path) -> dict[str, Any]:
    """Clone url at ref and run all four tools on it like on a fixture; write raw output to out/."""
    if not url.startswith("https://github.com/"):
        raise SystemExit("target must be an https://github.com/ URL ([sources] allow)")
    src = PROBE / "target" / url.rstrip("/").rsplit("/", 1)[-1]
    workspace.remove_tree(src)
    for args in (["clone", "-q", url, str(src)], ["-C", str(src), "checkout", "-q", ref]):
        res = proc.run(["git", *args], timeout_s=600)
        if res.exit_code != 0:
            raise SystemExit(f"git {args[0]} failed: {res.stderr.strip()}")
    commit = proc.run(["git", "-C", str(src), "rev-parse", "HEAD"], timeout_s=60).stdout.decode().strip()
    out.mkdir(parents=True, exist_ok=True)
    sj, cdx = out / "syft.json", out / "sbom.cdx.json"
    syft = run(
        "syft",
        [
            "scan",
            f"dir:{src}",
            "-c",
            str(CONFIG / "syft.yaml"),
            "-o",
            f"syft-json={sj}",
            "-o",
            f"cyclonedx-json={cdx}",
            "-q",
        ],
        day,
    )
    grype = run("grype", [f"sbom:{sj}", "-c", str(CONFIG / "grype.yaml"), "-o", "json"], day)
    osv = run(
        "osv-scanner",
        [
            "scan",
            "source",
            "-r",
            "--no-ignore",
            "--offline-vulnerabilities",
            *scanners.OSV_LOCAL_ONLY,
            "--format",
            "json",
            "--config",
            str(CONFIG / "osv-scanner.toml"),
            str(src),
        ],
        day,
    )
    gl_args = ["--config", str(CONFIG / "gitleaks.toml"), "--ignore-gitleaks-allow", "-r", "-", "-f", "json"]
    gl = run(
        "gitleaks", ["git", str(src), "--log-opts", ref, *gl_args, "--no-banner", "--exit-code", "0"], day
    )
    for name, res in (("grype.json", grype), ("osv.json", osv)):
        if res.stdout:
            (out / name).write_text(scrub(res.stdout.decode("utf-8"), src), encoding="utf-8")
    found = json.loads(gl.stdout) if gl.stdout else []
    leaks = [{k: f[k] for k in GITLEAKS_FIELDS if k in f} for f in found]
    (out / "gitleaks.json").write_text(scrub(json.dumps(leaks, indent=1), src), encoding="utf-8")
    exits = {"syft": syft.exit_code, "grype": grype.exit_code, "osv": osv.exit_code, "gitleaks": gl.exit_code}
    facts = {"url": url, "ref": ref, "commit": commit, "day": day, "exit": exits}
    (out / "target.json").write_text(json.dumps(facts, indent=2), encoding="utf-8")
    return facts


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    """Parse stage names (all stages when none are given) and the snapshot day."""
    ap = argparse.ArgumentParser(description=__doc__)
    # No choices=: Python 3.11 rejects an empty nargs="*" list against it (B-008).
    ap.add_argument("stages", nargs="*", help=f"any of {', '.join(STAGES)}; all when none given")
    ap.add_argument("--day", default=date.today().isoformat(), help="database snapshot folder name")
    ap.add_argument("--target", help="https://github.com/ repo to probe end to end instead of the fixtures")
    ap.add_argument("--ref", default="HEAD", help="commit or branch of --target")
    ap.add_argument("--out", default="results/04-tool-probe/raw", help="output folder for --target")
    args = ap.parse_args(argv)
    unknown = sorted(set(args.stages) - set(STAGES))
    if unknown:
        ap.error(f"unknown stage(s): {', '.join(unknown)}")
    args.stages = args.stages or list(STAGES)
    return args


def main(argv: list[str] | None = None) -> int:
    """Probe --target end to end, or run the chosen stages on the fixtures and merge facts into probe.json."""
    args = parse_args(argv)
    if args.target:
        print(json.dumps(probe_target(args.target, args.ref, args.day, workspace.ROOT / args.out)))
        return 0
    facts_path = OUT / "probe.json"
    facts: dict[str, Any] = json.loads(facts_path.read_text(encoding="utf-8")) if facts_path.exists() else {}
    facts["db_day"] = args.day
    facts["tools"] = {n: p.version for n, p in binaries.load_lock().items()}
    repos = fixtures() if set(args.stages) - {"db"} else {}
    for stage in args.stages:
        print(f"stage {stage} ...", flush=True)
        if stage == "db":
            stage_db(args.day, facts)
        else:
            FIXTURE_STAGES[stage](args.day, facts, repos)
    OUT.mkdir(parents=True, exist_ok=True)
    facts_path.write_text(scrub(json.dumps(facts, indent=2, sort_keys=True)) + "\n", encoding="utf-8")
    print(f"facts written to {facts_path.relative_to(workspace.ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
