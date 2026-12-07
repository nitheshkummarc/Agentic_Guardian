"""config/guardian.toml: weight tables sum to 100, each table holds one kind of value, no target named."""

import re
from typing import Any

from guardian.core import config


def _tables(node: dict[str, Any], prefix: str = "") -> list[tuple[str, dict[str, Any]]]:
    """Return every table in node with its dotted name."""
    out = [(prefix or "<root>", node)]
    for key, value in node.items():
        if isinstance(value, dict):
            out += _tables(value, f"{prefix}.{key}" if prefix else key)
    return out


def test_each_weight_table_sums_to_100() -> None:
    """Every [score.kinds.<kind>.weights] table sums to 100 (DESIGN.md section 10)."""
    kinds = config.load()["score"]["kinds"]
    assert set(kinds) == {"vuln", "secret", "signal"}
    for kind, tables in kinds.items():
        assert sum(tables["weights"].values()) == 100, kind


def test_every_table_holds_one_kind_of_value() -> None:
    """No table mixes sub-tables with plain values, so a loop over a table never meets both."""
    for name, table in _tables(config.load()):
        kinds = {isinstance(v, dict) for v in table.values()}
        assert len(kinds) <= 1, name


def test_priors_and_factors_are_fractions() -> None:
    """Priors and factor tables hold values in 0..1."""
    for name, table in _tables(config.load()["score"]):
        if name.endswith(("priors", "exposure", "exploitability", "reachability", "label_severity")):
            assert all(0 <= v <= 1 for v in table.values()), name


def test_no_analysis_target_in_defaults() -> None:
    """The defaults name no repository to analyse (D52): only hosts, never an owner/repo path."""
    text = config.DEFAULT_PATH.read_text(encoding="utf-8")
    assert re.search(r"github\.com/[\w.-]+/[\w.-]+", text) is None


def test_agent_call_caps_are_whole_numbers() -> None:
    """[agents] call caps, review_max included (D73), are integers of 0 or more: worst_case adds them."""
    agents = config.load()["agents"]
    for key in ("triage_top_n", "inspect_max", "review_max", "challenge_max"):
        assert isinstance(agents[key], int) and not isinstance(agents[key], bool) and agents[key] >= 0, key
