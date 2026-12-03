"""Unit tests for the CLI pipeline wiring.

run_scan / locate_usage / call_api are monkeypatched so these tests never
run a real Trivy scan or make a billed API call; write_prompt_files /
read_verdict_responses are exercised for real (plain file I/O, no cost) to
cover the manual-mode file round trip through the CLI.
"""

from vuln_analyzer import cli
from vuln_analyzer.models import ContextInfo, Finding, Verdict

EMPTY_CONTEXT = ContextInfo(is_imported=False, is_called=False, snippets=[])


def _finding(cve_id: str, package: str) -> Finding:
    return Finding(
        cve_id=cve_id,
        package=package,
        installed_version="1.0",
        fixed_version="1.1",
        cvss_score=7.5,
        description="desc",
    )


def test_run_pipeline_api_mode_writes_ranked_report(tmp_path, monkeypatch):
    findings = [_finding("CVE-reachable", "pkg-a"), _finding("CVE-unreachable", "pkg-b")]
    monkeypatch.setattr(cli, "run_scan", lambda target: findings)
    monkeypatch.setattr(cli, "locate_usage", lambda target, package: EMPTY_CONTEXT)

    def fake_call_api(finding, context, *, model):
        return Verdict(
            is_reachable=(finding.cve_id == "CVE-reachable"),
            confidence="high",
            rationale="r",
            suggested_action="a",
        )

    monkeypatch.setattr(cli, "call_api", fake_call_api)

    output = tmp_path / "report.md"
    cli.run_pipeline("some/target", str(output), llm_mode="api")

    report = output.read_text(encoding="utf-8")
    assert "Total findings: 2 (1 reachable, 1 not reachable)" in report
    # Reachable finding must be ranked first regardless of equal CVSS.
    assert report.index("CVE-reachable") < report.index("CVE-unreachable")


def test_run_pipeline_no_findings_writes_empty_report(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "run_scan", lambda target: [])
    output = tmp_path / "report.md"

    cli.run_pipeline("some/target", str(output), llm_mode="api")

    assert "No vulnerabilities found." in output.read_text(encoding="utf-8")


def test_run_pipeline_manual_mode_reports_pending_then_writes_once_complete(
    tmp_path, monkeypatch, capsys
):
    findings = [_finding("CVE-1", "pkg-a")]
    monkeypatch.setattr(cli, "run_scan", lambda target: findings)
    monkeypatch.setattr(cli, "locate_usage", lambda target, package: EMPTY_CONTEXT)

    output = tmp_path / "report.md"
    manual_dir = tmp_path / "manual_llm_runs"

    cli.run_pipeline(
        "some/target", str(output), llm_mode="manual", manual_dir=str(manual_dir)
    )
    assert not output.exists()
    assert "still need a pasted response" in capsys.readouterr().out
    assert (manual_dir / "CVE-1__pkg-a.prompt.md").exists()

    (manual_dir / "CVE-1__pkg-a.response.json").write_text(
        '{"is_reachable": true, "confidence": "high", "rationale": "r", "suggested_action": "a"}',
        encoding="utf-8",
    )

    cli.run_pipeline(
        "some/target", str(output), llm_mode="manual", manual_dir=str(manual_dir)
    )
    assert output.exists()
    assert "CVE-1" in output.read_text(encoding="utf-8")
