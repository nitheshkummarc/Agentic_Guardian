"""Command line entry point: guardian doctor (more commands arrive with their phases)."""

import argparse
import shutil
import sys

from guardian.core import binaries, proc, sandbox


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


def main(argv: list[str] | None = None) -> int:
    """Parse argv and run the chosen command."""
    ap = argparse.ArgumentParser(prog="guardian", description="Supply-chain analysis for a repository.")
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "doctor", help="check Python, git, pinned scanners, Docker and pinned images"
    ).set_defaults(func=cmd_doctor)
    args = ap.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
