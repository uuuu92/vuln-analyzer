"""Entry point: run the full pipeline (scan -> context -> LLM -> rank -> report).

Wires the five deterministic/LLM modules together exactly as described in
ARCHITECTURE.md section 3. Two LLM modes:
- "api" (default): calls the Claude API directly. Billed - see ARCHITECTURE.md
  2.1 for the cost estimate.
- "manual": writes prompt files for you to paste into an LLM chat by hand and
  reads back the pasted responses; no API key or cost. If any finding is
  still missing a response, no report is written and the pending CVEs are
  printed instead - rerun once you've pasted the rest.
"""

import argparse

from vuln_analyzer.context.code_locator import locate_usage
from vuln_analyzer.llm.client import DEFAULT_MODEL, call_api, read_verdict_responses, write_prompt_files
from vuln_analyzer.models import ContextInfo, Finding, Verdict
from vuln_analyzer.report.markdown_report import write_report
from vuln_analyzer.risk.ranker import rank_findings
from vuln_analyzer.scanner.trivy_runner import run_scan


def _collect_pairs(target: str) -> list[tuple[Finding, ContextInfo]]:
    """Scan the target and locate each finding's package usage (caching per
    package, since several CVEs usually share one package)."""
    findings = run_scan(target)
    context_cache: dict[str, ContextInfo] = {}
    pairs = []
    for finding in findings:
        if finding.package not in context_cache:
            context_cache[finding.package] = locate_usage(target, finding.package)
        pairs.append((finding, context_cache[finding.package]))
    return pairs


def _verdicts_via_api(
    pairs: list[tuple[Finding, ContextInfo]], model: str
) -> dict[str, Verdict]:
    return {finding.cve_id: call_api(finding, context, model=model) for finding, context in pairs}


def run_pipeline(
    target: str,
    output: str,
    *,
    llm_mode: str = "api",
    model: str = DEFAULT_MODEL,
    manual_dir: str = "manual_llm_runs",
) -> None:
    pairs = _collect_pairs(target)
    if not pairs:
        write_report([], output, target=target)
        print(f"No known vulnerabilities found. Report written to {output}")
        return

    if llm_mode == "api":
        verdicts = _verdicts_via_api(pairs, model)
    else:
        written = write_prompt_files(pairs, manual_dir)
        verdicts = read_verdict_responses(pairs, manual_dir)
        missing = [finding for finding, _context in pairs if finding.cve_id not in verdicts]
        if missing:
            print(f"Wrote {len(written)} prompt file(s) to {manual_dir}/.")
            print(f"{len(missing)} finding(s) still need a pasted response before a report can be generated:")
            for finding in missing:
                print(f"  - {finding.cve_id} ({finding.package})")
            return

    triples = [(finding, context, verdicts[finding.cve_id]) for finding, context in pairs]
    ranked = rank_findings(triples)
    write_report(ranked, output, target=target)
    reachable = sum(1 for r in ranked if r.verdict.is_reachable)
    print(f"Report written to {output} ({len(ranked)} findings, {reachable} reachable)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI-assisted vulnerability analysis and remediation ranking."
    )
    parser.add_argument("target", help="Path to the local git repo to scan")
    parser.add_argument("-o", "--output", default="report.md", help="Where to write the Markdown report")
    parser.add_argument(
        "--llm-mode",
        choices=["api", "manual"],
        default="api",
        help="'api' calls the Claude API directly (billed, default). 'manual' writes "
        "prompt files for you to paste by hand - see README.",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Model to use in api mode")
    parser.add_argument(
        "--manual-dir",
        default="manual_llm_runs",
        help="Where manual mode reads/writes prompt and response files",
    )
    args = parser.parse_args()
    run_pipeline(
        args.target,
        args.output,
        llm_mode=args.llm_mode,
        model=args.model,
        manual_dir=args.manual_dir,
    )


if __name__ == "__main__":
    main()
