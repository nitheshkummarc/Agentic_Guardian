"""core/redact.py: a secret becomes at most its known vendor prefix; never the value, never a hash."""

import hashlib

import pytest

from guardian.core import redact
from tests.fixtures import build

FAKES = build.fake_secrets()


@pytest.mark.parametrize(
    ("name", "prefix"),
    [
        ("AWS_KEY", "AKIA"),
        ("GH_TOKEN_ENV", "ghp_"),
        ("SLACK_TOKEN", "xoxb-"),
        ("NPM_TOKEN", "npm_"),
        ("PRIVATE_KEY", "-----BEGIN"),
    ],
)
def test_known_vendor_prefix_is_all_that_is_kept(name: str, prefix: str) -> None:
    """A planted fake reduces to its vendor prefix and nothing after it."""
    got = redact.prefix(FAKES[name])
    assert got == prefix and len(got) < len(FAKES[name])


@pytest.mark.parametrize("secret", ["hunter2-but-longer", "s3cr3t", ""])
def test_unknown_shape_keeps_nothing(secret: str) -> None:
    """A value with no known prefix keeps nothing at all."""
    assert redact.prefix(secret) is None


def test_no_hash_or_value_is_returned() -> None:
    """The result is never the value or a hash of it (guessable for low-entropy secrets)."""
    for value in FAKES.values():
        got = redact.prefix(value) or ""
        assert value not in got
        for algo in ("md5", "sha1", "sha256"):
            assert hashlib.new(algo, value.encode()).hexdigest() not in got
