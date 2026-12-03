"""Dev helper for the manual LLM mode (ARCHITECTURE.md step 6).

Not part of the installed package - a thin wrapper around
vuln_analyzer.llm.client so you can try the pipeline's prompt/response
shape by hand, with no API key, before the full CLI (step 9) exists.

`api` calls the real Claude API and is billed - see ARCHITECTURE.md 2.1 for
the cost estimate (a few cents at most for a small repo).

Usage:
  python scripts/manual_llm_run.py generate <target_repo> [--out manual_llm_runs]
  python scripts/manual_llm_run.py show     <target_repo> [--out manual_llm_runs]
  python scripts/manual_llm_run.py api      <target_repo> [--out manual_llm_runs] [--model claude-haiku-5-5]
"""

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vuln_analyzer.context.code_locator import locate_usage  # noqa: E402
from vuln_analyzer.llm.client import (  # noqa: E402
    DEFAULT_MODEL,
    call_api,
    read_verdict_responses,
    write_prompt_files,
)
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


def call_api_for_all(target_repo: str, out_dir: str, model: str) -> None:
    """Call the real Claude API for every finding. This is billed - see the
    cost estimate in ARCHITECTURE.md 2.1 before running on a large repo."""
    pairs = _collect_pairs(target_repo)
    print(f"Scanned {target_repo}: {len(pairs)} findings. Calling Claude API ({model})...")
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for finding, context in pairs:
        verdict = call_api(finding, context, model=model)
        response_path = out / f"{finding.cve_id}__{finding.package}.response.json"
        response_path.write_text(json.dumps(asdict(verdict)), encoding="utf-8")
        status = "REACHABLE" if verdict.is_reachable else "not reachable"
        print(f"  {finding.cve_id} ({finding.package}): {status}")
    print(f"Done. Run `show {target_repo}` to see full details.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("generate", "show", "api"):
        sub = subparsers.add_parser(name)
        sub.add_argument("target_repo")
        sub.add_argument("--out", default="manual_llm_runs")
        if name == "api":
            sub.add_argument("--model", default=DEFAULT_MODEL)

    args = parser.parse_args()
    if args.command == "generate":
        generate(args.target_repo, args.out)
    elif args.command == "show":
        show(args.target_repo, args.out)
    else:
        call_api_for_all(args.target_repo, args.out, args.model)


if __name__ == "__main__":
    main()
