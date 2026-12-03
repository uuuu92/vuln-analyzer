"""Risk Ranker (deterministic layer): merge CVSS + the LLM's reachability
verdict into a single priority score, then sort findings by it.

A reachable finding always outranks every unreachable one, regardless of
CVSS; within the same reachability, higher CVSS sorts first. This is pure
scoring logic - no LLM call happens here, see ARCHITECTURE.md section 3.
"""

from vuln_analyzer.models import ContextInfo, Finding, RankedFinding, Verdict

# Larger than the maximum possible CVSS score (10.0), so reachability always
# dominates the sort - a reachable low-CVSS finding still outranks an
# unreachable critical one.
REACHABLE_BONUS = 100.0


def score(finding: Finding, verdict: Verdict) -> float:
    cvss = finding.cvss_score or 0.0
    return cvss + (REACHABLE_BONUS if verdict.is_reachable else 0.0)


def rank_findings(
    items: list[tuple[Finding, ContextInfo, Verdict]],
) -> list[RankedFinding]:
    """Merge each (Finding, ContextInfo, Verdict) triple into a RankedFinding,
    sorted by priority_score descending (highest priority first)."""
    ranked = [
        RankedFinding(
            finding=finding,
            context=context,
            verdict=verdict,
            priority_score=score(finding, verdict),
        )
        for finding, context, verdict in items
    ]
    ranked.sort(key=lambda r: r.priority_score, reverse=True)
    return ranked
