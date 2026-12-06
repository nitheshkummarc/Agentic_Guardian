"""Recorded tool output from the phase 0 probe: safe to commit, complete, repo configs shown ignored."""

import json
from pathlib import Path
from typing import Any

import pytest

from guardian.core import binaries, workspace
from tests.contract import load_script
from tests.fixtures import build

OUT = workspace.ROOT / "tests" / "fixtures" / "tool-output"
VERSIONS = {name: pin.version for name, pin in binaries.load_lock().items()}
LODASH_PROTO = "GHSA-jf85-cpcp-j695"  # lodash 4.17.4 prototype pollution, named in the hostile configs


def _dir(tool: str) -> Path:
    """Return tests/fixtures/tool-output/<tool>-<pinned version>/."""
    return OUT / f"{tool}-{VERSIONS[tool]}"


def _json(tool: str, name: str) -> Any:
    """Load one recorded output file as JSON."""
    return json.loads((_dir(tool) / name).read_text(encoding="utf-8"))


def _grype_ids(doc: dict[str, Any]) -> set[str]:
    """Return every vulnerability id Grype matched."""
    return {m["vulnerability"]["id"] for m in doc.get("matches", [])}


def _osv_ids(doc: dict[str, Any]) -> set[str]:
    """Return every advisory id OSV-Scanner reported."""
    return {
        v["id"] for r in doc.get("results") or [] for p in r["packages"] for v in p.get("vulnerabilities", [])
    }


def _osv_packages(doc: dict[str, Any]) -> set[str]:
    """Return the package names OSV-Scanner reported vulnerabilities for."""
    return {p["package"]["name"] for r in doc.get("results") or [] for p in r["packages"]}


def test_output_exists_for_every_tool_and_fixture() -> None:
    """Each scanner has output per fixture, or probe.json records OSV exit 128 (no package sources)."""
    facts = json.loads((OUT / "probe.json").read_text(encoding="utf-8"))
    for name in build.NAMES:
        for tool, file in (
            ("syft", f"{name}.syft.json"),
            ("syft", f"{name}.cdx.json"),
            ("grype", f"{name}.grype.json"),
        ):
            assert (_dir(tool) / file).is_file(), f"{tool}: {file}"
        if not (_dir("osv-scanner") / f"{name}.osv.json").is_file():
            osv = facts["osv"][name]
            assert osv["exit"] == 128 and "No package sources found" in osv["stderr"], name
    for name in ("planted-secrets", "hostile-config"):
        assert (_dir("gitleaks") / f"{name}.git-nocheckout.json").is_file()


def test_osv_has_no_source_for_pyproject_or_manifestless_fixtures() -> None:
    """OSV-Scanner 2.7.1 reads no PEP 621 pyproject.toml, Zig or secrets-only repo (exit 128)."""
    facts = json.loads((OUT / "probe.json").read_text(encoding="utf-8"))
    for name in ("python-pyproject-app", "unknown-lang", "planted-secrets"):
        assert facts["osv"][name]["exit"] == 128, name


def test_no_secret_or_local_path_in_recorded_output() -> None:
    """Committed tool output holds placeholders only: no secret shape, no fake value, no local path."""
    values = build.fake_secrets().values()
    # Path tails without the drive catch every form a tool prints (B-012).
    local = {"/".join(p.resolve().parts[1:]) for p in (workspace.ROOT, Path.home())}
    local |= {t.replace("/", "\\") for t in local} | {t.replace("/", "\\\\") for t in local}
    for path in OUT.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8")
            assert build.SECRET_SHAPES.search(text) is None, f"secret-shaped string in {path.name}"
            assert not any(v in text for v in values), f"fake secret in {path.name}"
            assert not any(p in text for p in local), f"local path in {path.name}"


def test_syft_ignores_hostile_repo_config() -> None:
    """With our -c, empty working dir and HOME, the repo's .syft.yaml (exclude all) has no effect."""
    names = {a["name"] for a in _json("syft", "hostile-config.syft.json")["artifacts"]}
    assert {"lodash", "requests"} <= names


def test_grype_ignores_hostile_repo_config_and_the_threat_is_real() -> None:
    """Our Grype run reports the lodash advisory; the repo's .grype.yaml, if loaded, would hide it."""
    assert LODASH_PROTO in _grype_ids(_json("grype", "hostile-config.grype.json"))
    assert LODASH_PROTO not in _grype_ids(_json("grype", "hostile-config.repo-config.grype.json"))


def test_osv_ignores_hostile_repo_config_and_the_threat_is_real() -> None:
    """With our --config, lodash and requests advisories are reported; without it the repo file hides them."""
    ours = _json("osv-scanner", "hostile-config.osv.json")
    assert LODASH_PROTO in _osv_ids(ours)
    assert {"lodash", "requests"} <= _osv_packages(ours)
    theirs = _json("osv-scanner", "hostile-config.repo-config.osv.json")
    assert not {"lodash", "requests"} & _osv_packages(theirs)


def test_osv_no_ignore_defeats_hostile_gitignore() -> None:
    """Without --no-ignore the repo's .gitignore hides its lockfiles from OSV-Scanner (B-007)."""
    facts = json.loads((OUT / "probe.json").read_text(encoding="utf-8"))
    hidden = facts["osv"]["hostile-config.gitignore"]
    assert hidden["exit"] == 128 and "No package sources found" in hidden["stderr"]
    assert not (_dir("osv-scanner") / "hostile-config.gitignore.osv.json").exists()
    assert {"lodash", "requests"} <= _osv_packages(_json("osv-scanner", "hostile-config.osv.json"))


@pytest.mark.parametrize("variant", ["git-nocheckout"])
def test_gitleaks_our_way_finds_every_planted_secret_in_hostile_config(variant: str) -> None:
    """Git mode on a no-checkout clone with our config finds the allow-commented and ignore-listed secrets."""
    found = _json("gitleaks", f"hostile-config.{variant}.json")
    rules = {(f["File"], f["RuleID"]) for f in found}
    for s in build.expected("hostile-config")["secrets"]:
        assert (s["file"], s["rule"]) in rules, s["placeholder"]


def test_gitleaks_repo_controls_would_hide_secrets() -> None:
    """Each repo control works when given the chance: .gitleaks.toml, .gitleaksignore, gitleaks:allow."""

    def found(variant: str) -> set[tuple[str, str]]:
        """Return (file, rule) pairs Gitleaks reported in one hostile-config variant."""
        return {(f["File"], f["RuleID"]) for f in _json("gitleaks", f"hostile-config.{variant}.json")}

    assert found("git-no-config") == set()
    assert ("app/config.py", "github-pat") not in found("git-checkout")
    assert ("app/config.py", "aws-access-token") not in found("git-honour-allow")
    assert {("app/config.py", "github-pat"), ("app/config.py", "aws-access-token")} <= found("git-nocheckout")


def test_gitleaks_finds_planted_secrets_in_history() -> None:
    """Our way finds the history-only key; the rule ids match tests/expected/planted-secrets.toml."""
    found = _json("gitleaks", "planted-secrets.git-nocheckout.json")
    pairs = {(f["File"], f["RuleID"]) for f in found}
    for s in build.expected("planted-secrets")["secrets"]:
        if s["file"]:
            assert (s["file"], s["rule"]) in pairs, s["placeholder"]


def test_probe_runs_every_stage_by_default() -> None:
    """scripts/probe_tools.py with no stage names runs all stages; named stages run alone (B-008)."""
    mod = load_script("probe_tools")
    assert mod.parse_args([]).stages == list(mod.STAGES)
    assert mod.parse_args(["osv"]).stages == ["osv"]
    with pytest.raises(SystemExit):
        mod.parse_args(["nope"])


# Tool gaps found by the probe; anything else missing is a failure.
SYFT_MISSES = {"python-pyproject-app": {"pkg:pypi/jinja2@2.10"}}  # no PEP 621 [project] reader
SYFT_MISSING_EDGES = {"npm-app": {("pkg:npm/npm-app@1.0.0", "pkg:npm/is-number@7.0.0")}}  # no dev root edge


def _syft(name: str) -> tuple[set[str], set[tuple[str, str]]]:
    """Return Syft's purls and (dependent, dependency) edges for a fixture."""
    doc = _json("syft", f"{name}.syft.json")
    purls = {a["id"]: a["purl"].split("?")[0] for a in doc["artifacts"]}
    edges = {
        (purls[r["child"]], purls[r["parent"]])
        for r in doc["artifactRelationships"]
        if r["type"] == "dependency-of" and r["child"] in purls and r["parent"] in purls
    }
    return set(purls.values()), edges


@pytest.mark.parametrize("name", build.NAMES)
def test_syft_inventory_matches_known_answers(name: str) -> None:
    """Syft finds every expected component and root, nothing else, except the recorded gaps."""
    exp = build.expected(name)
    purls, _ = _syft(name)
    wanted = {c["purl"] for c in exp.get("components", [])} | {r["purl"] for r in exp.get("roots", [])}
    assert wanted - purls == SYFT_MISSES.get(name, set())
    assert purls - wanted == set()


@pytest.mark.parametrize("name", build.NAMES)
def test_syft_edges_match_known_answers(name: str) -> None:
    """Syft's dependency edges are all expected; only the recorded dev root edge is missing."""
    exp = build.expected(name)
    _, edges = _syft(name)
    wanted = {(e["from"], e["to"]) for e in exp.get("edges", [])}
    assert edges - wanted == set()
    assert wanted - edges == SYFT_MISSING_EDGES.get(name, set())


@pytest.mark.parametrize("name", [n for n in build.NAMES if n != "python-pyproject-app"])
def test_both_scanners_report_every_expected_advisory(name: str) -> None:
    """OSV-Scanner reports every expected id; Grype each by id or CVE alias unless OSV-only (D5, B-010)."""
    grype = _json("grype", f"{name}.grype.json")
    g_ids = {m["vulnerability"]["id"] for m in grype["matches"]}
    g_ids |= {r["id"] for m in grype["matches"] for r in m.get("relatedVulnerabilities", [])}
    osv_file = _dir("osv-scanner") / f"{name}.osv.json"
    o_ids: set[str] = set()
    if osv_file.is_file():
        for r in json.loads(osv_file.read_text(encoding="utf-8")).get("results") or []:
            for p in r["packages"]:
                for v in p.get("vulnerabilities", []):
                    o_ids.add(v["id"])
    for v in build.expected(name).get("vulns", []):
        ids = {v["id"], *v["aliases"]}
        # only = "osv-scanner": an advisory Grype's database does not carry (MAL- records).
        assert bool(ids & g_ids) == (v.get("only") != "osv-scanner"), f"grype and {v['id']}"
        assert v["id"] in o_ids, f"osv-scanner misses {v['id']}"


def test_osv_invents_a_version_for_an_unpinned_requirement() -> None:
    """OSV-Scanner reports flask 2.0 for 'flask>=2.0': a lower bound, not a fact (B-009); Syft drops it."""
    doc = _json("osv-scanner", "python-app.osv.json")
    versions = {p["package"]["name"]: p["package"]["version"] for r in doc["results"] for p in r["packages"]}
    assert versions.get("flask") == "2.0"
    purls, _ = _syft("python-app")
    assert not any(p.startswith("pkg:pypi/flask") for p in purls)
