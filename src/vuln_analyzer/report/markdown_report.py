"""Report Generator: render ranked findings as a human-readable Markdown report.

This is the last step in the pipeline, and it only renders text - no
remediation action is ever executed automatically (ARCHITECTURE.md section 1,
principle 2). Every "suggested_action" here is advisory for a human to read
and decide on.
"""

from pathlib import Path

from vuln_analyzer.models import RankedFinding


def generate_report(ranked_findings: list[RankedFinding], *, target: str = "") -> str:
    reachable_count = sum(1 for r in ranked_findings if r.verdict.is_reachable)
    not_reachable_count = len(ranked_findings) - reachable_count

    lines = ["# Vulnerability Report", ""]
    if target:
        lines += [f"Target: `{target}`", ""]
    lines += [
        f"Total findings: {len(ranked_findings)} "
        f"({reachable_count} reachable, {not_reachable_count} not reachable)",
        "",
        "No remediation action is executed automatically - every suggestion below "
        "is advisory text for you to review.",
        "",
    ]

    if not ranked_findings:
        lines.append("No vulnerabilities found.")
        return "\n".join(lines) + "\n"

    lines += [
        "## Findings (sorted by priority)",
        "",
        "| # | CVE | Package | Reachable | CVSS | Confidence | Fixed version |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, ranked in enumerate(ranked_findings, start=1):
        finding = ranked.finding
        verdict = ranked.verdict
        cvss = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "N/A"
        fixed = finding.fixed_version or "unknown"
        reachable = "REACHABLE" if verdict.is_reachable else "not reachable"
        lines.append(
            f"| {i} | {finding.cve_id} | {finding.package} | {reachable} | "
            f"{cvss} | {verdict.confidence} | {fixed} |"
        )

    lines += ["", "## Details", ""]
    for i, ranked in enumerate(ranked_findings, start=1):
        finding = ranked.finding
        verdict = ranked.verdict
        cvss = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "N/A"
        reachable = "REACHABLE" if verdict.is_reachable else "not reachable"
        lines += [
            f"### {i}. {finding.cve_id} ({finding.package}) - {reachable}",
            "",
            f"- Installed: `{finding.installed_version}` -> Fixed: `{finding.fixed_version or 'unknown'}`",
            f"- CVSS: {cvss} | Confidence: {verdict.confidence}",
            f"- Rationale: {verdict.rationale}",
            f"- Suggested action: {verdict.suggested_action}",
            "",
        ]

    return "\n".join(lines) + "\n"


def write_report(ranked_findings: list[RankedFinding], output_path: str, *, target: str = "") -> None:
    Path(output_path).write_text(generate_report(ranked_findings, target=target), encoding="utf-8")
