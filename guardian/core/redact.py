"""Masking: the only code that turns a secret into something shown, a known vendor prefix or nothing (D8)."""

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
