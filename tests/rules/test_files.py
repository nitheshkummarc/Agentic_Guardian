"""rules/files.py: committed .env and key files, secret-named literals in Dockerfiles and workflows."""

import pytest

from guardian.rules import files


def test_env_and_key_files_by_name_at_head_and_in_history() -> None:
    """planted-secrets: .env at HEAD and deploy/id_rsa only in history are both flagged, with where."""
    hits = files.file_hits(
        head=["app/settings.py", ".env"], history=[".env", "deploy/id_rsa", "app/settings.py"]
    )
    got = {(h.rule, h.file, h.at_head) for h in hits}
    assert got == {("env-file", ".env", True), ("key-file", "deploy/id_rsa", False)}


@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template", "docs/env.md", "key.pub"])
def test_examples_and_public_keys_are_not_flagged(name: str) -> None:
    """Template env files and public keys are not credentials."""
    assert files.file_hits(head=[name], history=[name]) == []


@pytest.mark.parametrize(
    "name", ["id_rsa", "certs/server.pem", "a/b.key", "store.p12", "x.pfx", "id_ed25519", ".env.prod"]
)
def test_credential_file_names(name: str) -> None:
    """Private-key and env file shapes are flagged by name."""
    assert len(files.file_hits(head=[name], history=[])) == 1


def test_dockerfile_secret_named_literals() -> None:
    """ARG/ENV with a secret-like name and a literal value are flagged by line; no value is kept."""
    text = (
        "FROM python:3.11\nENV SLACK_BOT_TOKEN=xoxb-1\nARG DB_PASSWORD=hunter2\nENV PATH=/usr/bin\n"
        "ARG API_KEY\nENV TOKEN=$FROM_BUILD\nENV app_secret plain\n"
    )
    hits = files.content_hits("Dockerfile", text)
    assert [(h.rule, h.line, h.detail) for h in hits] == [
        ("dockerfile-secret", 2, "ENV SLACK_BOT_TOKEN"),
        ("dockerfile-secret", 3, "ARG DB_PASSWORD"),
        ("dockerfile-secret", 7, "ENV app_secret"),
    ]
    assert all("hunter2" not in h.detail and "xoxb" not in h.detail for h in hits)


def test_workflow_env_literals_but_not_secret_references() -> None:
    """Workflow env keys with literal values are flagged; ${{ secrets.X }} references are not."""
    text = (
        "jobs:\n  a:\n    env:\n      GH_TOKEN: ghp_abc\n      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}\n"
        '      NAME: plain\n      password: "x"\n      API_KEY: Bearer ${{ secrets.KEY }}\n'
    )
    hits = files.content_hits(".github/workflows/ci.yml", text)
    assert [(h.rule, h.line, h.detail) for h in hits] == [
        ("workflow-secret", 4, "GH_TOKEN"),
        ("workflow-secret", 7, "password"),
    ]


def test_other_files_are_not_content_checked() -> None:
    """Only Dockerfiles and workflow files get the content rules."""
    assert files.content_hits("app/settings.py", "ENV TOKEN=abc\nTOKEN: abc\n") == []
    assert files.content_hits("config/app.yml", "TOKEN: abc\n") == []  # not a workflow (B-030)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/test_config.py", True),
        ("docs/setup.md", True),
        ("src/app_test.go", True),
        ("examples/a.js", True),
        ("app/settings.py", False),
        ("Dockerfile", False),
        ("latest/x.py", False),
    ],
)
def test_test_or_docs_paths(path: str, expected: bool) -> None:
    """Exposure 'test or docs path' by path: test and docs folders, test file names, Markdown."""
    assert files.is_test_or_docs(path) is expected
