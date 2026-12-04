"""Precision/recall evaluation against the demo repos (ARCHITECTURE.md step 10).

Ground truth is at the PACKAGE level, matching the "used vs unused vulnerable
package" design described in ARCHITECTURE.md. Runs across two fixture repos
to get more data points and cover a third category - "imported but never
called" - alongside the original "used" / "never imported" pair:

- demo_vulnerable_repo: requests (used) vs flask (never imported)
- demo_vulnerable_repo_2: jinja2 (used) vs werkzeug (imported but never
  called) vs urllib3 (never imported)

werkzeug was chosen for the "imported but never called" slot specifically
because it is pure Python: unlike a C-extension-wrapping package such as
`cryptography` (bundles OpenSSL, which loads at import time), nothing in
werkzeug executes just from `import werkzeug`, so "not reachable" is an
unambiguous ground truth here. An earlier version of this eval used
`cryptography` for that slot and got 3 false positives the model could
actually defend (OpenSSL is loaded at import time) - that was a flaw in the
eval's ground truth, not a model error. See README's evaluation section for
that finding.

This ground truth is still coarser than true per-CVE reachability - several
CVEs need specific conditions a bare import/call doesn't trigger (e.g. a
Session created with verify=False), so the model correctly marks some of them
not-reachable even though the package itself is used. That shows up here as
lower recall, not a model error - see the printed caveat.

Calls the real Claude API (billed) - see ARCHITECTURE.md 2.1 for the cost
estimate (a few cents at most for these repos' ~29 findings combined).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vuln_analyzer.cli import _collect_pairs  # noqa: E402
from vuln_analyzer.llm.client import DEFAULT_MODEL, LLMClientError, call_api  # noqa: E402

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "tests" / "fixtures"

# Ground truth: is this package actually used anywhere in its demo repo?
# (per repo, since package names aren't unique across them)
REPOS = [
    {
        "path": str(FIXTURES_DIR / "demo_vulnerable_repo"),
        "ground_truth": {
            "requests": True,  # imported and called in app.py
            "flask": False,  # listed in requirements.txt, never imported
        },
    },
    {
        "path": str(FIXTURES_DIR / "demo_vulnerable_repo_2"),
        "ground_truth": {
            "jinja2": True,  # imported and called
            "werkzeug": False,  # imported, but never called (pure Python - no ambiguity)
            "urllib3": False,  # never imported at all
        },
    },
]


def main() -> None:
    true_positives = false_positives = false_negatives = true_negatives = 0
    total_findings = 0
    errors: list[str] = []

    for repo in REPOS:
        print(f"=== {repo['path']} ===")
        pairs = _collect_pairs(repo["path"])
        total_findings += len(pairs)
        for finding, context in pairs:
            expected = repo["ground_truth"][finding.package]
            try:
                verdict = call_api(finding, context, model=DEFAULT_MODEL)
            except LLMClientError as exc:
                errors.append(f"{finding.cve_id} ({finding.package}): {exc}")
                print(f"{finding.cve_id} ({finding.package}): ERROR - {exc}")
                continue
            predicted = verdict.is_reachable

            if expected and predicted:
                true_positives += 1
            elif not expected and predicted:
                false_positives += 1
            elif expected and not predicted:
                false_negatives += 1
            else:
                true_negatives += 1

            print(f"{finding.cve_id} ({finding.package}): expected={expected} predicted={predicted}")
        print()

    precision = (
        true_positives / (true_positives + false_positives)
        if (true_positives + false_positives)
        else None
    )
    recall = (
        true_positives / (true_positives + false_negatives)
        if (true_positives + false_negatives)
        else None
    )

    judged = true_positives + false_positives + false_negatives + true_negatives
    print(f"Total findings scanned: {total_findings}")
    print(f"Successfully judged: {judged}")
    print(f"Errors (API call failed twice / unparseable reply): {len(errors)}")
    for line in errors:
        print(f"  - {line}")
    print(
        f"TP={true_positives} FP={false_positives} "
        f"FN={false_negatives} TN={true_negatives}"
    )
    print(f"Precision: {precision:.2f}" if precision is not None else "Precision: n/a")
    print(f"Recall: {recall:.2f}" if recall is not None else "Recall: n/a")
    print()
    print(
        "Caveat: ground truth here is per-package (is the package used at all), "
        "not per-CVE. Several CVEs need specific conditions the demo apps don't "
        "trigger (e.g. a Session with verify=False, or calling a specific "
        "function), so the model correctly marks some of them not-reachable "
        "even though the package itself is used - that shows up here as lower "
        "recall, not a model error. The 'imported but never called' package "
        "(werkzeug) is included to check the model doesn't get swayed into "
        "a reachable verdict just because an import line exists."
    )


if __name__ == "__main__":
    main()
