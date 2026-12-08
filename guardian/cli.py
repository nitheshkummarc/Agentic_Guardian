"""Command line entry point: guardian run, step, doctor and ui (more commands arrive with their phases)."""

import argparse
import shutil
import sys
from pathlib import Path
from typing import Any

from guardian.core import binaries, config, plugins, proc, sandbox, workspace
from guardian.steps import s6_sandbox, s8_report, sequence


def doctor_checks() -> list[sandbox.Check]:
    """Run every environment check: Python, git, pinned scanner binaries, then Docker and pinned images."""
    checks = [sandbox.Check("python", sys.version_info[:2] == (3, 11), sys.version.split()[0])]
    git = shutil.which("git")
    if git is None:
        checks.append(sandbox.Check("git", False, "git not found on PATH"))
    else:
        res = proc.run([git, "--version"], timeout_s=30)
        version = binaries.parse_version(res.stdout.decode(errors="replace"))
        checks.append(sandbox.Check("git", res.exit_code == 0, version or res.error or res.stderr.strip()))
    for s in binaries.check(binaries.load_lock()):
        detail = f"{s.found} (pinned {s.pinned})" if s.path else "missing; run scripts/setup_tools.py"
        checks.append(sandbox.Check(s.name, s.ok, detail))
    checks.extend(sandbox.docker_checks(binaries.load_images(), sandbox.find_docker()))
    return checks


def cmd_doctor(_: argparse.Namespace) -> int:
    """Print one line per check and return 1 if any failed."""
    checks = doctor_checks()
    for c in checks:
        print(f"{'ok  ' if c.ok else 'FAIL'}  {c.name:14} {c.detail}")
    failed = [c.name for c in checks if not c.ok]
    print(
        f"\n{len(checks) - len(failed)} of {len(checks)} checks passed"
        + (f"; failed: {', '.join(failed)}" if failed else "")
    )
    return 1 if failed else 0


def cmd_run(args: argparse.Namespace) -> int:
    """Run every step on the target, printing one line per step as it finishes; 0 when s1 to s4 are ok."""

    def show(e: dict[str, Any]) -> None:
        """Print a finished step's summary and notes."""
        if e["event"] == "step_finished":
            print(f"  {e['step']} {e['status']}: {e['summary']}")
            for note in e["notes"]:
                print(f"    note: {note}")

    cfg = config.load(args.config)
    run, statuses = sequence.run_all(
        args.target, consent_by=args.consent_by, cfg=cfg, ref=args.ref, base_ref=args.base_ref, emit=show
    )
    print(f"run {run.id}: {run.root}")
    return 0 if all(statuses.get(s) == "ok" for s in ("s1", "s2", "s3", "s4")) else 1


def cmd_step(args: argparse.Namespace) -> int:
    """Run s6 on an A2-approved set of an existing run, then refresh the report; exit 0 only for VERIFIED."""
    cfg = config.load(args.config)
    run = workspace.open_run(workspace.RUNS, args.run)
    reg = plugins.discover(enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"])
    res = s6_sandbox.validate(run, cfg, reg, args.set)
    print(f"s6 {res.status}: set {res.set}, verdict {res.verdict}")
    for c in res.checks:
        print(f"  {c.name:9} {c.status:8} {c.detail}")
    for note in res.notes:
        print(f"  note: {note}")
    s8_report.report(run)
    return 0 if res.verdict == "VERIFIED" else 1


def cmd_ui(args: argparse.Namespace) -> int:
    """Serve the API for runs/ and the built frontend on 127.0.0.1 until stopped."""
    import uvicorn

    from guardian.api.app import FRONTEND, create_app

    built = (FRONTEND / "index.html").is_file()
    if not built:
        print("frontend not built: run npm ci and npm run build in frontend/; serving the API only")
    app = create_app(cfg=config.load(args.config), frontend=FRONTEND if built else None)
    print(f"open http://127.0.0.1:{args.port}/")
    # Loopback only: the API records approvals and has no login.
    uvicorn.run(app, host="127.0.0.1", port=args.port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse argv and run the chosen command."""
    ap = argparse.ArgumentParser(prog="guardian", description="Supply-chain analysis for a repository.")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "doctor", help="check Python, git, pinned scanners, Docker and pinned images"
    ).set_defaults(func=cmd_doctor)
    run = sub.add_parser("run", help="analyse a repository: git URL, .zip or folder")
    run.add_argument("target", help="https git URL on an allowed host, a .zip, or a folder")
    run.add_argument(
        "--consent-by", required=True, help="name of the person who agrees to analyse the target"
    )
    run.add_argument("--ref", help="commit, tag or branch to analyse")
    run.add_argument("--base-ref", help="earlier ref to compare against (change rules)")
    run.add_argument("--config", type=Path, help="user config overriding config/guardian.toml")
    run.set_defaults(func=cmd_run)
    step = sub.add_parser("step", help="run one step on an existing run (s6: validate an A2-approved set)")
    step.add_argument("name", choices=["s6"], help="the step; s6 is the only step run on its own so far")
    step.add_argument("--run", required=True, help="run id under runs/")
    step.add_argument("--set", required=True, help="set id approved at A2, e.g. A0001")
    step.add_argument("--config", type=Path, help="user config overriding config/guardian.toml")
    step.set_defaults(func=cmd_step)
    ui = sub.add_parser("ui", help="serve the web app and its API on 127.0.0.1")
    ui.add_argument("--port", type=int, default=8765, help="local port (default 8765)")
    ui.add_argument("--config", type=Path, help="user config overriding config/guardian.toml")
    ui.set_defaults(func=cmd_ui)
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
