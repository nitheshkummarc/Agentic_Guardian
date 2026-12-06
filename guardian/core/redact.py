"""Masking: the only code that turns a secret into something shown, a known vendor prefix or nothing (D8)."""

import re

MASK = "[MASKED]"

# Non-secret prefixes vendors put on their tokens; longest match wins. No hash is ever kept.
PREFIXES = (
    "AKIA",
    "ASIA",
    "ABIA",
    "ACCA",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "xapp-",
    "npm_",
    "pypi-",
    "sk_live_",
    "rk_live_",
    "sk_test_",
    "-----BEGIN",
)


def prefix(secret: str) -> str | None:
    """Return the known vendor prefix secret starts with, or None."""
    found = [p for p in PREFIXES if secret.startswith(p)]
    return max(found, key=len) if found else None


# A known prefix plus a token body with at least one digit; the egress scan catches the rest (R2).
_TOKEN = re.compile(
    "(?:"
    + "|".join(re.escape(p) for p in sorted(set(PREFIXES) - {"-----BEGIN"}, key=len, reverse=True))
    + r")(?=[A-Za-z_\-]*\d)[A-Za-z0-9_\-]{12,}"
)
_PEM = re.compile(r"-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END[A-Z0-9 ]*PRIVATE KEY-----|\Z)", re.S)


def mask(text: str) -> tuple[str, int]:
    """Replace private key blocks and prefixed vendor tokens with MASK; return the text and the count."""
    text, keys = _PEM.subn(MASK, text)
    text, tokens = _TOKEN.subn(MASK, text)
    return text, keys + tokens
