"""Unit tests for the Scanner Wrapper's JSON parsing (no real Trivy process involved)."""

import json
from pathlib import Path

from vuln_analyzer.scanner.trivy_runner import parse_trivy_json

FIXTURE = Path(__file__).parent / "fixtures" / "sample_trivy_output.json"


def load_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_parses_every_vulnerability_in_the_report():
    findings = parse_trivy_json(load_fixture())
    assert len(findings) == 9


def test_finding_fields_are_pulled_from_the_right_json_keys():
    findings = parse_trivy_json(load_fixture())
    flask_dos = next(f for f in findings if f.cve_id == "CVE-2018-1000656")

    assert flask_dos.package == "flask"
    assert flask_dos.installed_version == "0.12"
    assert flask_dos.fixed_version == "0.12.3"
    assert flask_dos.cvss_score == 7.5
    assert "denial of service" in flask_dos.description.lower()


def test_missing_fixed_version_becomes_none():
    data = load_fixture()
    data["Results"][0]["Vulnerabilities"][0].pop("FixedVersion")
    findings = parse_trivy_json(data)
    assert findings[0].fixed_version is None


def test_no_results_key_returns_empty_list():
    assert parse_trivy_json({}) == []
