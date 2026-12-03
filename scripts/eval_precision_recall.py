"""Precision/recall evaluation against the demo repo (ARCHITECTURE.md step 10).

Ground truth is at the PACKAGE level, matching the "used vs unused vulnerable
package" design described in ARCHITECTURE.md: every finding for `requests`
is treated as reachable (the package is imported and called in app.py) and
every finding for `flask` is treated as not reachable (the package is listed
in requirements.txt but never imported anywhere). This is coarser than true
per-CVE reachability - several `requests` CVEs need specific conditions the
demo app doesn't trigger (e.g. a Session created with verify=False), so the
model correctly marks some of them not-reachable even though the package
itself is used. That shows up here as lower recall, not a model error - see
the printed caveat.

Calls the real Claude API (billed) - see ARCHITECTURE.md 2.1 for the cost
estimate (a few cents at most for this repo's 9 findings).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from vuln_analyzer.cli import _collect_pairs  # noqa: E402
from vuln_analyzer.llm.client import DEFAULT_MODEL, call_api  # noqa: E402

DEMO_REPO = str(
    Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "demo_vulnerable_repo"
)

# Ground truth: is this package actually used anywhere in the demo repo?
GROUND_TRUTH_REACHABLE_PACKAGE = {
    "requests": True,  # imported and called in app.py
    "flask": False,  # listed in requirements.txt, never imported
}


def main() -> None:
    pairs = _collect_pairs(DEMO_REPO)
    true_positives = false_positives = false_negatives = true_negatives = 0

    for finding, context in pairs:
        verdict = call_api(finding, context, model=DEFAULT_MODEL)
        expected = GROUND_TRUTH_REACHABLE_PACKAGE[finding.package]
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

    print()
    print(
        f"TP={true_positives} FP={false_positives} "
        f"FN={false_negatives} TN={true_negatives}"
    )
    print(f"Precision: {precision:.2f}" if precision is not None else "Precision: n/a")
    print(f"Recall: {recall:.2f}" if recall is not None else "Recall: n/a")
    print()
    print(
        "Caveat: ground truth here is per-package (is the package used at all), "
        "not per-CVE. Several requests CVEs need specific conditions the demo "
        "app doesn't trigger (e.g. a Session with verify=False), so the model "
        "correctly marks some of them not-reachable even though the package "
        "itself is used - that shows up here as lower recall, not a model error."
    )


if __name__ == "__main__":
    main()
