"""Band calibration (DESIGN.md section 11), kind vuln: each case lands in its intended band."""

from guardian.core.models import Score
from guardian.steps import s4_prioritise
from tests.steps.test_s4_prioritise import CFG, EPSS, KEV, comp, vuln


def test_reachable_kev_vulnerability_scores_critical() -> None:
    """A reachable KEV vulnerability is Critical even with a low label, no fix and dev-only exposure."""
    v = vuln(aliases=["CVE-2021-44228"], scores=[], cvss=None, severity="low", fixed_in=[])
    p = s4_prioritise.score_vuln(v, comp(dev=True), kev=KEV, epss=EPSS, cfg=CFG, reach="R1")
    assert p.band == "critical"


def test_dev_only_low_epss_vulnerability_scores_at_most_medium() -> None:
    """A dev-only, low-EPSS vulnerability is at most Medium even at CVSS 10, reachable and fixable."""
    top = Score(tool="grype", source="nvd", version="3.1", vector=None, score=10.0)
    epss = EPSS["CVE-2026-25645"]  # real EPSS 0.00223 (2026-11-26), not in KEV
    assert epss is not None and epss.epss < 0.01 and "CVE-2026-25645" not in KEV.entries
    v = vuln(aliases=["CVE-2026-25645"], scores=[top], cvss=top)
    p = s4_prioritise.score_vuln(v, comp(direct=True, dev=True), kev=KEV, epss=EPSS, cfg=CFG, reach="R3")
    assert p.band in ("medium", "low", "info")


def test_head_cloud_key_scores_at_least_high() -> None:
    """A cloud access key committed at HEAD in app code scores at least High (DESIGN.md section 11)."""
    from tests.steps.test_s4_secret import secret

    p = s4_prioritise.score_secret(secret(), cfg=CFG)
    assert p.band in ("high", "critical")


def test_unpinned_third_party_ci_action_scores_medium() -> None:
    """A third-party action pinned by tag, not commit SHA, scores Medium (DESIGN.md section 11)."""
    from tests.steps.test_signals_steps import signal

    assert s4_prioritise.score_signal(signal(), cfg=CFG).band == "medium"
