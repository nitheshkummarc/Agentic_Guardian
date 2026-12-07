"""Command line entry point: guardian run, step, doctor and ui (more commands arrive with their phases)."""

import argparse
import shutil
import sys
from pathlib import Path

from guardian.core import binaries, config, plugins, proc, sandbox, workspace
from guardian.steps import (
    s1_intake,
    s2_inventory,
    s3_risks,
    s4_prioritise,
    s5_investigate,
    s5_plans,
    s6_sandbox,
    s8_report,
)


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
    """Run the pipeline steps built so far on the target; print where the run folder is."""
    cfg = config.load(args.config)
    run, res = s1_intake.intake(
        args.target, consent_by=args.consent_by, cfg=cfg, ref=args.ref, base_ref=args.base_ref
    )
    commit = res.snapshot.commit if res.snapshot else None
    print(f"run {run.id}: s1 {res.status}, {len(res.manifests)} manifests routed, commit {commit}")
    reg = plugins.discover(enabled=cfg["plugins"]["enabled"], disabled=cfg["plugins"]["disabled"])
    inv = s2_inventory.inventory(run, cfg, reg)
    print(
        f"  s2 {inv.status}: {len(inv.components)} components, {len(inv.edges)} edges, {len(inv.gaps)} gaps"
    )
    vul = s3_risks.risks(run, cfg, registry=reg)
    snapshot = vul.db.snapshot if vul.db else None
    print(
        f"  s3 {vul.status}: {len(vul.vulns)} vulnerabilities, {vul.counts.get('advisories', 0)} advisories,"
        f" {len(vul.secrets)} secrets, {len(vul.signals)} signals, database snapshot {snapshot}"
    )
    pri = s4_prioritise.prioritise(run, cfg, registry=reg)
    bands = ", ".join(f"{pri.counts.get(f'band_{b}', 0)} {b}" for b in (*s4_prioritise.BANDS, "info"))
    print(f"  s4 {pri.status}: {len(pri.priorities)} scored ({bands}), {pri.counts.get('kev', 0)} in KEV")
    # Plans before the agents: the Upgrade Reviewer reads them; plans never read agent output (R8, D74).
    pl = s5_plans.plans(run, cfg, reg)
    print(
        f"  plans {pl.status}: {pl.counts.get('actionable', 0)} actionable,"
        f" {pl.counts.get('manual', 0)} manual ({pl.counts['secret']} secrets), {pl.counts['major']} major"
    )
    model, why_not = s5_investigate.default_model(cfg)
    inv5 = s5_investigate.investigate(run, cfg, reg, model, why_not, s5_investigate.role_models(cfg))
    print(
        f"  s5 {inv5.status}: {len(inv5.opinions)} AI opinions, {len(inv5.inspections)} inspections,"
        f" {len(inv5.reviews)} plan reviews, {inv5.counts.get('calls', 0)} agent calls"
    )
    why = "waiting for Gate A2: no set approved yet" + (
        "; Docker not installed" if sandbox.find_docker() is None else ""
    )
    s6 = s6_sandbox.not_run(run, why)
    print(f"  s6 {s6.status}: {why}")
    rep = s8_report.report(run)
    print(f"  s8 {rep.status}: {', '.join(str(run.root / f) for f in rep.files)}")
    for note in res.notes + inv.notes + vul.notes + pri.notes + inv5.notes + pl.notes:
        print(f"  note: {note}")
    return 0 if res.status == inv.status == vul.status == pri.status == "ok" else 1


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
    """Serve the approval API for runs/ on 127.0.0.1 until stopped."""
    import uvicorn

    from guardian.api.app import create_app

    # Loopback only: the API records approvals and has no login.
    uvicorn.run(create_app(cfg=config.load(args.config)), host="127.0.0.1", port=args.port, log_level="info")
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
    ui = sub.add_parser("ui", help="serve the approval API (Gates A1, A2) on 127.0.0.1")
    ui.add_argument("--port", type=int, default=8765, help="local port (default 8765)")
    ui.add_argument("--config", type=Path, help="user config overriding config/guardian.toml")
    ui.set_defaults(func=cmd_ui)
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
