"""Unit tests for the Markdown Report Generator."""

from vuln_analyzer.models import ContextInfo, Finding, RankedFinding, Verdict
from vuln_analyzer.report.markdown_report import generate_report, write_report

EMPTY_CONTEXT = ContextInfo(is_imported=False, is_called=False, snippets=[])


def _ranked(cve_id: str, is_reachable: bool, cvss: float | None, fixed_version: str | None) -> RankedFinding:
    finding = Finding(
        cve_id=cve_id,
        package="pkg",
        installed_version="1.0",
        fixed_version=fixed_version,
        cvss_score=cvss,
        description="desc",
    )
    verdict = Verdict(
        is_reachable=is_reachable,
        confidence="medium",
        rationale=f"rationale for {cve_id}",
        suggested_action=f"action for {cve_id}",
    )
    return RankedFinding(
        finding=finding, context=EMPTY_CONTEXT, verdict=verdict, priority_score=0.0
    )


def test_report_header_counts_reachable_vs_not():
    report = generate_report(
        [_ranked("CVE-1", True, 9.8, "2.0"), _ranked("CVE-2", False, 2.0, "1.1")]
    )
    assert "Total findings: 2 (1 reachable, 1 not reachable)" in report


def test_report_includes_table_row_and_detail_section_per_finding():
    report = generate_report([_ranked("CVE-1", True, 7.5, "0.12.3")])
    assert "| 1 | CVE-1 | pkg | REACHABLE | 7.5 | medium | 0.12.3 |" in report
    assert "### 1. CVE-1 (pkg) - REACHABLE" in report
    assert "rationale for CVE-1" in report
    assert "action for CVE-1" in report


def test_report_handles_missing_cvss_and_fixed_version():
    report = generate_report([_ranked("CVE-1", False, None, None)])
    assert "| 1 | CVE-1 | pkg | not reachable | N/A | medium | unknown |" in report


def test_empty_findings_list_reports_no_vulnerabilities():
    report = generate_report([])
    assert "No vulnerabilities found." in report
    assert "Total findings: 0 (0 reachable, 0 not reachable)" in report


def test_report_includes_target_when_given():
    report = generate_report([], target="tests/fixtures/demo_vulnerable_repo")
    assert "Target: `tests/fixtures/demo_vulnerable_repo`" in report


def test_write_report_saves_to_disk(tmp_path):
    output_path = tmp_path / "report.md"
    write_report([_ranked("CVE-1", True, 7.5, "0.12.3")], str(output_path))
    assert output_path.exists()
    assert "CVE-1" in output_path.read_text(encoding="utf-8")
