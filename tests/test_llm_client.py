"""Unit tests for the LLM client's prompt building and manual-mode file I/O.

No network calls and no API key anywhere in this file - these only exercise
template filling and JSON parsing.
"""

import json

import pytest

from vuln_analyzer.llm import client as llm_client
from vuln_analyzer.llm.client import (
    LLMClientError,
    build_prompt,
    call_api,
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


def test_parse_verdict_response_strips_markdown_code_fence():
    """Models sometimes wrap JSON in ```json fences despite instructions not to."""
    fenced = (
        "```json\n"
        + json.dumps(
            {
                "is_reachable": True,
                "confidence": "low",
                "rationale": "fenced response",
                "suggested_action": "upgrade",
            }
        )
        + "\n```"
    )
    verdict = parse_verdict_response(fenced)
    assert verdict.is_reachable is True
    assert verdict.rationale == "fenced response"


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


class _FakeBlock:
    def __init__(self, block_type: str, text: str = ""):
        self.type = block_type
        self.text = text


class _FakeMessages:
    def __init__(self, response):
        self._response = response
        self.last_kwargs = None

    def create(self, **kwargs):
        self.last_kwargs = kwargs
        return self._response


class _FakeClient:
    def __init__(self, response):
        self.messages = _FakeMessages(response)


def test_call_api_parses_the_text_block_and_ignores_thinking_blocks(monkeypatch):
    payload = json.dumps(
        {
            "is_reachable": True,
            "confidence": "medium",
            "rationale": "flask is reachable via the app factory.",
            "suggested_action": "Upgrade flask to 0.12.3.",
        }
    )
    fake_response = type(
        "FakeResponse", (), {"content": [_FakeBlock("thinking", ""), _FakeBlock("text", payload)]}
    )()
    fake_client = _FakeClient(fake_response)

    monkeypatch.setattr(llm_client.anthropic, "Anthropic", lambda: fake_client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")

    context = ContextInfo(is_imported=True, is_called=True, snippets=["app.py:1: import flask"])
    verdict = call_api(FINDING, context)

    assert verdict.is_reachable is True
    assert verdict.suggested_action == "Upgrade flask to 0.12.3."
    assert fake_client.messages.last_kwargs["model"] == llm_client.DEFAULT_MODEL
    assert "CVE-2018-1000656" in fake_client.messages.last_kwargs["messages"][0]["content"]


def test_call_api_requires_an_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    context = ContextInfo(is_imported=False, is_called=False, snippets=[])
    with pytest.raises(LLMClientError, match="ANTHROPIC_API_KEY"):
        call_api(FINDING, context)


class _FakeMessagesSequence:
    """Returns a different canned response on each successive create() call -
    simulates a flaky first reply (e.g. unescaped quote breaking the JSON)
    followed by a clean one, to test call_api's one retry."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.call_count = 0

    def create(self, **kwargs):
        response = self._responses[self.call_count]
        self.call_count += 1
        return response


def test_call_api_retries_once_after_a_malformed_reply(monkeypatch):
    bad_response = type(
        "FakeResponse",
        (),
        {"content": [_FakeBlock("text", '{"is_reachable": false, "rationale": "oops')], "stop_reason": "end_turn"},
    )()
    good_payload = json.dumps(
        {
            "is_reachable": False,
            "confidence": "high",
            "rationale": "retry succeeded",
            "suggested_action": "none needed",
        }
    )
    good_response = type(
        "FakeResponse", (), {"content": [_FakeBlock("text", good_payload)], "stop_reason": "end_turn"}
    )()

    fake_messages = _FakeMessagesSequence([bad_response, good_response])
    fake_client = type("FakeClient", (), {"messages": fake_messages})()

    monkeypatch.setattr(llm_client.anthropic, "Anthropic", lambda: fake_client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")

    context = ContextInfo(is_imported=False, is_called=False, snippets=[])
    verdict = call_api(FINDING, context)

    assert fake_messages.call_count == 2
    assert verdict.rationale == "retry succeeded"


def test_call_api_raises_after_two_malformed_replies(monkeypatch):
    bad_response = type(
        "FakeResponse",
        (),
        {"content": [_FakeBlock("text", "not json at all")], "stop_reason": "end_turn"},
    )()
    fake_messages = _FakeMessagesSequence([bad_response, bad_response])
    fake_client = type("FakeClient", (), {"messages": fake_messages})()

    monkeypatch.setattr(llm_client.anthropic, "Anthropic", lambda: fake_client)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-key")

    context = ContextInfo(is_imported=False, is_called=False, snippets=[])
    with pytest.raises(LLMClientError, match="not valid JSON"):
        call_api(FINDING, context)

    assert fake_messages.call_count == 2
