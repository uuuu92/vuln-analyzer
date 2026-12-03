"""Dev helper for the manual LLM mode (ARCHITECTURE.md step 6).

Not part of the installed package - a thin wrapper around
vuln_analyzer.llm.client so you can try the pipeline's prompt/response
shape by hand, with no API key, before the full CLI (step 9) exists.

Usage:
  python scripts/manual_llm_run.py generate <target_repo> [--out manual_llm_runs]
  python scripts/manual_llm_run.py show     <target_repo> [--out manual_llm_runs]
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vuln_analyzer.context.code_locator import locate_usage  # noqa: E402
from vuln_analyzer.llm.client import read_verdict_responses, write_prompt_files  # noqa: E402
from vuln_analyzer.models import ContextInfo, Finding  # noqa: E402
from vuln_analyzer.scanner.trivy_runner import run_scan  # noqa: E402


def _collect_pairs(target_repo: str) -> list[tuple[Finding, ContextInfo]]:
    findings = run_scan(target_repo)
    context_cache: dict[str, ContextInfo] = {}
    pairs = []
    for finding in findings:
        if finding.package not in context_cache:
            context_cache[finding.package] = locate_usage(target_repo, finding.package)
        pairs.append((finding, context_cache[finding.package]))
    return pairs


def generate(target_repo: str, out_dir: str) -> None:
    pairs = _collect_pairs(target_repo)
    written = write_prompt_files(pairs, out_dir)
    print(f"Scanned {target_repo}: {len(pairs)} findings.")
    print(f"Wrote {len(written)} prompt files to {out_dir}/")
    print(
        f"Next: open each *.prompt.md in {out_dir}/, paste it into an LLM chat, "
        f"and save the JSON reply as the matching *.response.json."
    )


def show(target_repo: str, out_dir: str) -> None:
    pairs = _collect_pairs(target_repo)
    verdicts = read_verdict_responses(pairs, out_dir)
    if not verdicts:
        print(f"No responses found yet in {out_dir}/ (looking for *.response.json).")
        return
    for finding, _context in pairs:
        verdict = verdicts.get(finding.cve_id)
        if verdict is None:
            print(f"{finding.cve_id} ({finding.package}): pending")
            continue
        status = "REACHABLE" if verdict.is_reachable else "not reachable"
        print(f"{finding.cve_id} ({finding.package}): {status} [{verdict.confidence}]")
        print(f"  rationale: {verdict.rationale}")
        print(f"  suggested_action: {verdict.suggested_action}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("generate", "show"):
        sub = subparsers.add_parser(name)
        sub.add_argument("target_repo")
        sub.add_argument("--out", default="manual_llm_runs")

    args = parser.parse_args()
    (generate if args.command == "generate" else show)(args.target_repo, args.out)


if __name__ == "__main__":
    main()
