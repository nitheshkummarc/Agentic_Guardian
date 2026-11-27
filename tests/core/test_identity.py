"""Tests for core/identity.py: purl parsing and the generic name and version rules."""

import pytest

from guardian.core import identity


@pytest.mark.parametrize(
    ("purl", "parts"),
    [
        ("pkg:npm/lodash@4.17.4", ("npm", None, "lodash", "4.17.4")),
        ("pkg:npm/%40babel/core@7.0.0", ("npm", "@babel", "core", "7.0.0")),
        ("pkg:pypi/requests@2.19.1", ("pypi", None, "requests", "2.19.1")),
        ("pkg:golang/golang.org/x/text@v0.3.0", ("golang", "golang.org/x", "text", "v0.3.0")),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            ("maven", "org.apache.logging.log4j", "log4j-core", "2.14.1"),
        ),
        ("pkg:github/actions/checkout@v4", ("github", "actions", "checkout", "v4")),
        ("pkg:npm/goof@1.0.1?package-id=abc#sub", ("npm", None, "goof", "1.0.1")),
        ("pkg:generic/thing", ("generic", None, "thing", None)),
    ],
)
def test_parse_purl(purl: str, parts: tuple[str, str | None, str, str | None]) -> None:
    """A purl splits into type, namespace, name and version; qualifiers and subpath are dropped."""
    p = identity.parse_purl(purl)
    assert (p.type, p.namespace, p.name, p.version) == parts


def test_canonical_keeps_identity() -> None:
    """canonical() sorts qualifiers and keeps the subpath: two actions in one repo stay two (B-016)."""
    assert identity.canonical("pkg:npm/x@1?b=2&a=1#sub/dir") == "pkg:npm/x@1?a=1&b=2#sub/dir"
    analyze = identity.canonical("pkg:github/github/codeql-action@v1#analyze")
    assert analyze != identity.canonical("pkg:github/github/codeql-action@v1#init")
    assert identity.canonical("pkg:npm/lodash@4.17.4") == "pkg:npm/lodash@4.17.4"


@pytest.mark.parametrize("bad", ["npm/lodash@1", "pkx:npm/lodash@1", "pkg:", "pkg:npm", "pkg:npm/", ""])
def test_bad_purl_is_refused(bad: str) -> None:
    """Strings that are not purls raise ValueError."""
    with pytest.raises(ValueError):
        identity.parse_purl(bad)


def test_generic_version_key_orders_numeric_parts() -> None:
    """The generic version order compares numeric parts as numbers (heuristic, DESIGN.md section 6)."""
    versions = ["1.10.0", "1.2.0", "1.9.9", "v0.3.0", "2.0"]
    assert sorted(versions, key=identity.generic_version_key) == ["v0.3.0", "1.2.0", "1.9.9", "1.10.0", "2.0"]


def test_generic_name_is_lowercase() -> None:
    """The generic name rule lowercases."""
    assert identity.generic_norm_name("Flask") == "flask"


def test_match_key_joins_scanner_and_inventory_purls() -> None:
    """Qualifiers, case and a leading v differ between tools and still match; subpath counts (B-019)."""
    assert identity.match_key("pkg:golang/golang.org/x/text@0.3.0") == identity.match_key(
        "pkg:golang/golang.org/x/text@v0.3.0"
    )
    assert identity.match_key("pkg:npm/debug@2.6.8?source=PUBLIC_REGISTRY") == identity.match_key(
        "pkg:npm/debug@2.6.8"
    )
    assert identity.match_key("pkg:pypi/Flask@2.0") == identity.match_key("pkg:pypi/flask@2.0")
    assert identity.match_key("pkg:npm/debug@2.6.8") != identity.match_key("pkg:npm/debug@2.6.9")
    assert identity.match_key("pkg:github/a/b@v1#x.yml") != identity.match_key("pkg:github/a/b@v1#y.yml")
