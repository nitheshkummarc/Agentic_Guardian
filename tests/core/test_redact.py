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


@pytest.mark.parametrize("name", ["AWS_KEY", "GH_TOKEN_ENV", "SLACK_TOKEN", "NPM_TOKEN", "PRIVATE_KEY"])
def test_mask_removes_prefixed_tokens_and_key_blocks(name: str) -> None:
    """mask() replaces each fake vendor token and the whole private key block with MASK, and counts it."""
    value = FAKES[name]
    text, n = redact.mask(f"before\n{value}\nafter")
    assert n == 1 and value.splitlines()[0] not in text and value.splitlines()[-1] not in text
    assert text == f"before\n{redact.MASK}\nafter"


@pytest.mark.parametrize(
    "text", ["npm_config_cache=/tmp", "ghp_ is the GitHub prefix", "ASIA PACIFIC", "sk_live_"]
)
def test_mask_leaves_ordinary_words(text: str) -> None:
    """A prefix in ordinary text (no digit in a 12+ character body) is not masked."""
    assert redact.mask(text) == (text, 0)
