"""Unit tests for the Risk Ranker's scoring and sort order."""

from vuln_analyzer.models import ContextInfo, Finding, Verdict
from vuln_analyzer.risk.ranker import rank_findings, score

EMPTY_CONTEXT = ContextInfo(is_imported=False, is_called=False, snippets=[])


def _finding(cve_id: str, cvss: float | None) -> Finding:
    return Finding(
        cve_id=cve_id,
        package="pkg",
        installed_version="1.0",
        fixed_version="1.1",
        cvss_score=cvss,
        description="desc",
    )


def _verdict(is_reachable: bool) -> Verdict:
    return Verdict(
        is_reachable=is_reachable,
        confidence="high",
        rationale="r",
        suggested_action="a",
    )


def test_reachable_always_scores_above_unreachable_regardless_of_cvss():
    low_cvss_reachable = score(_finding("A", 2.0), _verdict(True))
    high_cvss_unreachable = score(_finding("B", 9.8), _verdict(False))
    assert low_cvss_reachable > high_cvss_unreachable


def test_higher_cvss_scores_higher_within_the_same_reachability():
    assert score(_finding("A", 9.8), _verdict(True)) > score(_finding("B", 2.0), _verdict(True))
    assert score(_finding("A", 9.8), _verdict(False)) > score(_finding("B", 2.0), _verdict(False))


def test_missing_cvss_score_is_treated_as_zero():
    assert score(_finding("A", None), _verdict(False)) == 0.0
    assert score(_finding("A", None), _verdict(True)) == 100.0


def test_rank_findings_sorts_highest_priority_first():
    items = [
        (_finding("unreachable-critical", 9.8), EMPTY_CONTEXT, _verdict(False)),
        (_finding("reachable-low", 2.0), EMPTY_CONTEXT, _verdict(True)),
        (_finding("reachable-high", 9.8), EMPTY_CONTEXT, _verdict(True)),
    ]

    ranked = rank_findings(items)

    assert [r.finding.cve_id for r in ranked] == [
        "reachable-high",
        "reachable-low",
        "unreachable-critical",
    ]
    assert ranked[0].priority_score > ranked[1].priority_score > ranked[2].priority_score
