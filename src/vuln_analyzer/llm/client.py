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
- api mode: not implemented yet (ARCHITECTURE.md step 6 follow-up) - once
  manual mode has been validated, add an `anthropic` Messages call that
  reuses build_prompt() / parse_verdict_response() unchanged.
"""

import json
from pathlib import Path

from vuln_analyzer.models import ContextInfo, Finding, Verdict

PROMPT_TEMPLATE_PATH = Path(__file__).parent / "prompts" / "context_analysis.md"

_REQUIRED_VERDICT_FIELDS = {"is_reachable", "confidence", "rationale", "suggested_action"}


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
        data = json.loads(response_text)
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
