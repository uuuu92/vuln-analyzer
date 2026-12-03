"""Unit tests for the LLM client's prompt building and manual-mode file I/O.

No network calls and no API key anywhere in this file - these only exercise
template filling and JSON parsing.
"""

import json

import pytest

from vuln_analyzer.llm.client import (
    build_prompt,
    parse_verdict_response,
    read_verdict_responses,
    write_prompt_files,
)
from vuln_analyzer.models import ContextInfo, Finding

FINDING = Finding(
    cve_id="CVE-2018-1000656",
    package="flask",
    installed_version="0.12",
    fixed_version="0.12.3",
    cvss_score=7.5,
    description="Denial of service via crafted JSON file.",
)


def test_build_prompt_fills_in_scanner_and_context_data():
    context = ContextInfo(is_imported=True, is_called=True, snippets=["app.py:3: flask.Flask(__name__)"])
    prompt = build_prompt(FINDING, context)

    assert "CVE-2018-1000656" in prompt
    assert "flask" in prompt
    assert "0.12.3" in prompt
    assert "Denial of service" in prompt
    assert "app.py:3: flask.Flask(__name__)" in prompt


def test_build_prompt_handles_no_usage_evidence():
    context = ContextInfo(is_imported=False, is_called=False, snippets=[])
    prompt = build_prompt(FINDING, context)
    assert "(none found)" in prompt


def test_parse_verdict_response_round_trip():
    payload = json.dumps(
        {
            "is_reachable": False,
            "confidence": "high",
            "rationale": "flask is never imported in this repo.",
            "suggested_action": "No action needed; remove the unused dependency if desired.",
        }
    )
    verdict = parse_verdict_response(payload)
    assert verdict.is_reachable is False
    assert verdict.confidence == "high"
    assert "never imported" in verdict.rationale


def test_parse_verdict_response_rejects_invalid_json():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_verdict_response("not json")


def test_parse_verdict_response_rejects_missing_fields():
    with pytest.raises(ValueError, match="missing fields"):
        parse_verdict_response(json.dumps({"is_reachable": True}))


def test_manual_mode_round_trip(tmp_path):
    context = ContextInfo(is_imported=False, is_called=False, snippets=[])
    pairs = [(FINDING, context)]

    written = write_prompt_files(pairs, str(tmp_path))
    assert len(written) == 1
    assert written[0].name == "CVE-2018-1000656__flask.prompt.md"

    # No response pasted back yet -> omitted, not an error.
    assert read_verdict_responses(pairs, str(tmp_path)) == {}

    response_path = tmp_path / "CVE-2018-1000656__flask.response.json"
    response_path.write_text(
        json.dumps(
            {
                "is_reachable": False,
                "confidence": "high",
                "rationale": "unused dependency",
                "suggested_action": "none needed",
            }
        ),
        encoding="utf-8",
    )

    verdicts = read_verdict_responses(pairs, str(tmp_path))
    assert set(verdicts) == {"CVE-2018-1000656"}
    assert verdicts["CVE-2018-1000656"].is_reachable is False
