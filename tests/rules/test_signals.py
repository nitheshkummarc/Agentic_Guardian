"""rules/docker.py and rules/ci.py: Dockerfile and workflow signals against mixed-app's known answers."""

import tomllib
from pathlib import Path

import pytest

from guardian.core import workspace
from guardian.rules import ci, docker
from tests.fixtures import build

REPO = Path(__file__).resolve().parents[1] / "fixtures" / "repos" / "mixed-app"
RULES = tomllib.loads((workspace.ROOT / "guardian" / "rules" / "rules.toml").read_text(encoding="utf-8"))


def planted() -> set[tuple[str, int]]:
    """Return the (file, line) of every planted signal in mixed-app's known answers."""
    return {(s["file"], s["line"]) for s in build.expected("mixed-app")["signals"]}


def test_dockerfile_signals_match_the_planted_lines() -> None:
    """mixed-app Dockerfile: latest tag (line 1) and a remote script piped to a shell (line 2)."""
    hits = docker.hits("Dockerfile", (REPO / "Dockerfile").read_text(encoding="utf-8"))
    assert {(h.rule, h.line) for h in hits} == {("docker-latest-tag", 1), ("docker-curl-pipe-shell", 2)}
    assert {("Dockerfile", h.line) for h in hits} <= planted()


def test_install_command_is_left_to_the_plugin() -> None:
    """Line 5 (npm install, not npm ci) is a plugin's build_file_signals, never a rules/ hit (rule 1)."""
    hits = docker.hits("Dockerfile", (REPO / "Dockerfile").read_text(encoding="utf-8"))
    assert 5 not in {h.line for h in hits}


def test_workflow_signals_match_the_planted_lines() -> None:
    """mixed-app ci.yml: third-party action on a tag (line 8), remote script piped to bash (line 9)."""
    path = ".github/workflows/ci.yml"
    hits = ci.hits(path, (REPO / path).read_text(encoding="utf-8"))
    assert {(h.rule, h.line) for h in hits} == {("ci-unpinned-action", 8), ("ci-curl-pipe-shell", 9)}
    assert {(path, h.line) for h in hits} <= planted()


@pytest.mark.parametrize(
    ("line", "flagged"),
    [
        ("FROM node:latest", True),
        ("FROM node", True),
        ("FROM --platform=linux/amd64 python AS build", True),
        ("FROM node:22-bookworm-slim", False),
        ("FROM node@sha256:" + "a" * 64, False),
        ("FROM node:latest@sha256:" + "a" * 64, False),  # a digest pins it whatever the tag (B-033)
        ("FROM scratch", False),
        ("FROM build", False),  # an earlier stage, not an image
        ("FROM ${BASE}", False),  # resolved at build time
    ],
)
def test_latest_tag_cases(line: str, flagged: bool) -> None:
    """Untagged or latest base images are flagged; tags, digests, scratch, stages and variables are not."""
    text = "FROM node:22 AS build\n" + line + "\n"
    assert (
        any(h.rule == "docker-latest-tag" and h.line == 2 for h in docker.hits("Dockerfile", text)) is flagged
    )


@pytest.mark.parametrize(
    ("cmd", "flagged"),
    [
        ("RUN curl -fsSL https://x.invalid/i.sh | sh", True),
        ("RUN wget -qO- https://x.invalid/i.sh | bash -s --", True),
        ("RUN curl https://x.invalid/i.sh | sudo bash", True),
        ("RUN curl -o /tmp/i.sh https://x.invalid/i.sh && sha256sum -c sums", False),
        ("RUN echo hi | sh", False),
    ],
)
def test_pipe_to_shell_cases(cmd: str, flagged: bool) -> None:
    """A download piped straight into a shell is flagged; a saved, checked download is not."""
    assert bool(docker.hits("Dockerfile", f"FROM node:22\n{cmd}\n")) is flagged


@pytest.mark.parametrize(
    ("uses", "flagged"),
    [
        ("example-org/deploy-action@v1", True),
        ("snyk/actions/setup@master", True),
        ("example-org/deploy-action@" + "a" * 40, False),
        ("actions/checkout@v4", False),
        ("github/codeql-action/init@v2", False),
        ("./.github/actions/local", False),
        ("docker://alpine:3.19", False),
    ],
)
def test_unpinned_action_cases(uses: str, flagged: bool) -> None:
    """Third-party actions not pinned to a commit SHA are flagged; first-party, local, docker, SHA are not."""
    text = f"jobs:\n  a:\n    steps:\n      - uses: {uses}\n"
    assert bool(ci.hits(".github/workflows/x.yml", text)) is flagged


def test_signal_details_never_copy_the_command_line() -> None:
    """A piped download keeps only the tools involved, never the line (it may hold a token)."""
    # A marker in the URL stands in for a token (a real-looking header would trip the repo's own leak scan).
    text = "FROM node:22\nRUN curl -fsSL https://x.invalid/i.sh?key=MARKER123 | sh\n"
    hits = docker.hits("Dockerfile", text)
    assert hits and all("MARKER123" not in h.detail and "x.invalid" not in h.detail for h in hits)


def test_other_files_are_not_read() -> None:
    """Only Dockerfiles and workflow files are checked."""
    assert docker.hits("app/run.sh", "curl https://x.invalid | sh\n") == []
    assert ci.hits("config/ci.yml", "      - uses: example-org/a@v1\n") == []


def test_every_rule_declares_severity_pattern_and_target() -> None:
    """rules.toml: each rule has a severity in 0..1, attack_pattern or hygiene, ci or container, a title."""
    for name, rule in RULES["rules"].items():
        assert 0 <= rule["severity"] <= 1 and rule["pattern"] in ("attack_pattern", "hygiene"), name
        assert rule["target"] in ("ci", "container") and rule["title"], name
    used = {"docker-latest-tag", "docker-curl-pipe-shell", "ci-unpinned-action", "ci-curl-pipe-shell"}
    assert used == set(RULES["rules"])
