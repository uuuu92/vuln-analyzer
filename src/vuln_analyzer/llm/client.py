"""LLM contextual-analysis layer: the only module that calls an LLM.

The LLM is never asked whether a CVE exists - that has already been confirmed
deterministically by the Scanner Wrapper. It only judges, given the CVE
description and how the package is actually used in this repo, whether the
vulnerability is realistically reachable, and writes the rationale /
suggested remediation text a human will read.

Two ways to get a Verdict:
- manual mode (implemented here): write_prompt_files() saves one prompt per
  finding for you to paste into Claude.ai (or any chat) by hand;
  read_verdict_responses() reads back the pasted JSON reply. No API key and
  no billed calls - useful for validating the prompt/response shape before
  wiring up automated calls.
- api mode: call_api() calls the Claude API directly (billed). It reuses
  build_prompt() / parse_verdict_response() unchanged, so the prompt and
  parsing logic never diverge between the two modes.
"""

import json
import os
import re
from pathlib import Path

from dotenv import load_dotenv

from vuln_analyzer.models import ContextInfo, Finding, Verdict

try:
    import anthropic
except ImportError:  # pragma: no cover - anthropic is in requirements.txt
    anthropic = None

load_dotenv()

PROMPT_TEMPLATE_PATH = Path(__file__).parent / "prompts" / "context_analysis.md"

_REQUIRED_VERDICT_FIELDS = {"is_reachable", "confidence", "rationale", "suggested_action"}

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```$", re.DOTALL)


def _strip_code_fence(text: str) -> str:
    """Models sometimes wrap JSON in a ```json ... ``` fence despite being told
    not to - strip it if present so parsing still works."""
    match = _CODE_FENCE_RE.match(text.strip())
    return match.group(1) if match else text

# Cheap, stateless classification+summarization task - see ARCHITECTURE.md 2.1.
DEFAULT_MODEL = "claude-haiku-5-5"


class LLMClientError(RuntimeError):
    """Raised when the Claude API call can't be made or fails."""


def build_prompt(finding: Finding, context: ContextInfo) -> str:
    """Fill the shared prompt template with one finding's scanner + context data."""
    template = PROMPT_TEMPLATE_PATH.read_text(encoding="utf-8")
    snippets = "\n".join(context.snippets) if context.snippets else "(none found)"
    return template.format(
        cve_id=finding.cve_id,
        package=finding.package,
        installed_version=finding.installed_version,
        fixed_version=finding.fixed_version or "unknown",
        description=finding.description,
        is_imported=context.is_imported,
        snippets=snippets,
    )


def parse_verdict_response(response_text: str) -> Verdict:
    """Parse the model's JSON reply into a Verdict. Raises ValueError on bad input."""
    try:
        data = json.loads(_strip_code_fence(response_text))
    except json.JSONDecodeError as exc:
        raise ValueError(f"LLM response is not valid JSON: {exc}") from exc

    missing = _REQUIRED_VERDICT_FIELDS - data.keys()
    if missing:
        raise ValueError(f"LLM response is missing fields: {sorted(missing)}")

    return Verdict(
        is_reachable=bool(data["is_reachable"]),
        confidence=str(data["confidence"]),
        rationale=str(data["rationale"]),
        suggested_action=str(data["suggested_action"]),
    )


def _slug(finding: Finding) -> str:
    return f"{finding.cve_id}__{finding.package}"


def write_prompt_files(
    findings_with_context: list[tuple[Finding, ContextInfo]], output_dir: str
) -> list[Path]:
    """Write one `<CVE>__<package>.prompt.md` file per finding for manual mode.

    Paste each file's contents into an LLM chat, then save the reply as the
    sibling `<CVE>__<package>.response.json` in the same directory.
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for finding, context in findings_with_context:
        path = out / f"{_slug(finding)}.prompt.md"
        path.write_text(build_prompt(finding, context), encoding="utf-8")
        written.append(path)
    return written


def read_verdict_responses(
    findings_with_context: list[tuple[Finding, ContextInfo]], output_dir: str
) -> dict[str, Verdict]:
    """Read back manually-pasted `<CVE>__<package>.response.json` files.

    Returns a dict keyed by finding.cve_id for whichever responses exist yet;
    a finding with no response file is simply omitted (not an error), so a
    partial manual run still works.
    """
    out = Path(output_dir)
    verdicts: dict[str, Verdict] = {}
    for finding, _context in findings_with_context:
        response_path = out / f"{_slug(finding)}.response.json"
        if not response_path.exists():
            continue
        verdicts[finding.cve_id] = parse_verdict_response(
            response_path.read_text(encoding="utf-8")
        )
    return verdicts


def _call_api_once(prompt: str, model: str) -> Verdict:
    """One API call + parse attempt. Raises LLMClientError on any failure,
    with enough detail (stop_reason, raw text) to diagnose it."""
    try:
        response = anthropic.Anthropic().messages.create(
            model=model,
            # 2048, not 1024: some models spend part of the budget on
            # extended thinking before writing the JSON reply, and a smaller
            # limit has been observed to cut the response off before any
            # valid JSON appears (see ARCHITECTURE.md evaluation notes).
            max_tokens=2048,
            messages=[{"role": "user", "content": prompt}],
        )
    except anthropic.APIStatusError as exc:
        raise LLMClientError(f"Claude API returned an error: {exc}") from exc
    except anthropic.APIConnectionError as exc:
        raise LLMClientError(f"Could not reach the Claude API: {exc}") from exc

    text = "".join(block.text for block in response.content if block.type == "text").strip()
    if not text:
        raise LLMClientError(
            f"Claude API response had no text content to parse "
            f"(stop_reason={response.stop_reason!r})."
        )

    try:
        return parse_verdict_response(text)
    except ValueError as exc:
        raise LLMClientError(
            f"{exc} (stop_reason={response.stop_reason!r}, raw text: {text[:200]!r})"
        ) from exc


def call_api(finding: Finding, context: ContextInfo, *, model: str = DEFAULT_MODEL) -> Verdict:
    """Call the Claude API directly and parse its reply into a Verdict. Billed.

    Requires ANTHROPIC_API_KEY to be set (picked up from a local .env file via
    load_dotenv(), or from the real environment). Raises LLMClientError if the
    SDK isn't installed or the API call fails.

    Retries once on a malformed reply (truncated output, or - observed in
    practice - an unescaped quote inside a JSON string value): this is a
    one-off sampling slip, not a persistent error, so a second attempt is
    worth the extra call before giving up.
    """
    if anthropic is None:
        raise LLMClientError(
            "the 'anthropic' package isn't installed; run `pip install -r requirements.txt`."
        )
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise LLMClientError(
            "ANTHROPIC_API_KEY is not set. Copy .env.example to .env and fill in your key."
        )

    prompt = build_prompt(finding, context)
    try:
        return _call_api_once(prompt, model)
    except LLMClientError:
        return _call_api_once(prompt, model)
