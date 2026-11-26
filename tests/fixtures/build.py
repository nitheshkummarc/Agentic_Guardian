"""Build a fixture repo from tests/fixtures/repos/<name>/ into a git repo, planting generated fake secrets.

The committed fixture files hold only placeholders such as @@AWS_KEY@@. Fake secret values are
derived from a fixed seed at build time, so no secret-shaped string is ever committed to this
project, and tests can recompute a value to assert its absence without printing it.
"""

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

from guardian.core import proc, workspace

REPOS = Path(__file__).resolve().parent / "repos"
NAMES = (
    "npm-app",
    "python-app",
    "python-pyproject-app",
    "go-app",
    "mixed-app",
    "maven-app",
    "unknown-lang",
    "planted-secrets",
    "hostile-config",
)
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
# Fixed identity and dates so every build of a fixture has the same commit ids.
GIT_ENV = {
    "GIT_AUTHOR_NAME": "Fixture Author",
    "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
    "GIT_COMMITTER_NAME": "Fixture Author",
    "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    "GIT_AUTHOR_DATE": "2026-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z",
    "GIT_CONFIG_NOSYSTEM": "1",
}


def _stream(label: str, n: int, alphabet: str) -> str:
    """Return n characters from alphabet derived from label by SHA-256 (deterministic, not random)."""
    out, counter = [], 0
    while len(out) < n:
        digest = hashlib.sha256(f"supply-guardian-fixture:{label}:{counter}".encode()).digest()
        out.extend(alphabet[b % len(alphabet)] for b in digest)
        counter += 1
    return "".join(out[:n])


def _private_key(label: str) -> str:
    """Return a PEM-shaped fake RSA private key (random bytes, not a key)."""
    raw = hashlib.sha256(label.encode()).digest() * 24
    body = base64.b64encode(raw).decode()
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "\n".join(["-----BEGIN RSA PRIVATE KEY-----", *lines, "-----END RSA PRIVATE KEY-----"])


def fake_secrets() -> dict[str, str]:
    """Return every placeholder name mapped to its generated fake value."""
    return {
        "AWS_KEY": "AKIA" + _stream("aws-1", 16, _B32),
        "AWS_KEY_ALLOWED": "AKIA" + _stream("aws-2", 16, _B32),
        "GH_TOKEN_TEST": "ghp_" + _stream("gh-test", 36, _ALNUM),
        "GH_TOKEN_ENV": "ghp_" + _stream("gh-env", 36, _ALNUM),
        "GH_TOKEN_WORKFLOW": "ghp_" + _stream("gh-wf", 36, _ALNUM),
        "GH_TOKEN_MSG": "ghp_" + _stream("gh-msg", 36, _ALNUM),
        "GH_TOKEN_IGNORED": "ghp_" + _stream("gh-ignored", 36, _ALNUM),
        "SLACK_TOKEN": "xoxb-"
        + _stream("slack-a", 12, "0123456789")
        + "-"
        + _stream("slack-b", 12, "0123456789")
        + "-"
        + _stream("slack-c", 24, _ALNUM),
        "NPM_TOKEN": "npm_" + _stream("npm", 36, _ALNUM),
        "PRIVATE_KEY": _private_key("deploy-key"),
    }


def _fill(text: str, secrets: dict[str, str]) -> str:
    """Replace each @@NAME@@ placeholder with its fake value."""
    for key, value in secrets.items():
        text = text.replace(f"@@{key}@@", value)
    return text


@dataclass(frozen=True)
class Commit:
    """One fixture commit: files to add from the fixture folder, files to delete, and the message."""

    message: str
    add: tuple[str, ...] = ()
    remove: tuple[str, ...] = ()
    all_files: bool = False


HISTORY: dict[str, tuple[Commit, ...]] = {
    "planted-secrets": (
        Commit(
            "initial app",
            add=(
                "README.md",
                "app/settings.py",
                "tests/test_config.py",
                "Dockerfile",
                ".github/workflows/deploy.yml",
            ),
        ),
        Commit("add deploy key and env file", add=("deploy/id_rsa", ".env")),
        Commit("remove deploy key", remove=("deploy/id_rsa",)),
        Commit("rotate token @@GH_TOKEN_MSG@@", add=("CHANGELOG.md",)),
    ),
}


def _git(repo: Path, *args: str) -> str:
    """Run git in repo through core/proc.py with the fixed identity; raise on failure."""
    res = proc.run(["git", "-C", str(repo), "-c", "core.autocrlf=false", *args], timeout_s=60, env=GIT_ENV)
    if res.exit_code != 0:
        raise RuntimeError(f"git {args[0]} failed: {res.stderr.strip() or res.error}")
    return res.stdout.decode().strip()


def _copy(src_root: Path, dest: Path, rel: str, secrets: dict[str, str]) -> None:
    """Copy one fixture file to dest with placeholders filled, byte-exact otherwise."""
    target = dest / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(_fill((src_root / rel).read_text(encoding="utf-8"), secrets).encode("utf-8"))


def _hostile_ignore(dest: Path, first_commit: str) -> str:
    """Return a .gitleaksignore that lists the planted GitHub token's fingerprints (git and dir mode)."""
    rel = "app/config.py"
    line = next(
        i
        for i, text in enumerate((dest / rel).read_text(encoding="utf-8").splitlines(), 1)
        if "GH_TOKEN" in text
    )
    return f"{first_commit}:{rel}:github-pat:{line}\n{rel}:github-pat:{line}\n"


def build(name: str, dest: Path) -> Path:
    """Build fixture name into dest (under .cache/) as a git repo on branch main and return dest."""
    src_root = REPOS / name
    if not src_root.is_dir():
        raise FileNotFoundError(f"no fixture named {name}")
    # dest is deleted and rebuilt, so it must be a folder under the workspace's .cache/ (D54).
    if not dest.resolve().is_relative_to((workspace.ROOT / ".cache").resolve()):
        raise ValueError(f"fixture builds go under .cache/, not {dest}")
    workspace.remove_tree(dest)
    dest.mkdir(parents=True)
    secrets = fake_secrets()
    every = tuple(sorted(p.relative_to(src_root).as_posix() for p in src_root.rglob("*") if p.is_file()))
    _git(dest, "init", "-q", "-b", "main")
    for commit in HISTORY.get(name, (Commit("initial", all_files=True),)):
        for rel in every if commit.all_files else commit.add:
            _copy(src_root, dest, rel, secrets)
        for rel in commit.remove:
            (dest / rel).unlink()
        _git(dest, "add", "-A")
        _git(dest, "commit", "-q", "-m", _fill(commit.message, secrets))
    if name == "hostile-config":
        # The ignore file needs the first commit id, so it is written and committed after it.
        (dest / ".gitleaksignore").write_text(
            _hostile_ignore(dest, _git(dest, "rev-parse", "HEAD")), encoding="utf-8"
        )
        _git(dest, "add", ".gitleaksignore")
        _git(dest, "commit", "-q", "-m", "ignore findings")
    return dest
