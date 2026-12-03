"""Scanner Wrapper (deterministic layer): run Trivy and parse its JSON into Findings.

Trivy is the source of truth for "does this known CVE exist" - this module never
guesses at a CVE, it only reparses what Trivy's own vulnerability database already
matched by package name/version.
"""

import json
import shutil
import subprocess

from vuln_analyzer.models import Finding

TRIVY_BINARY = "trivy"


class TrivyNotFoundError(RuntimeError):
    """Raised when the trivy CLI is not on PATH."""


class TrivyScanError(RuntimeError):
    """Raised when the trivy CLI exits with a non-zero status."""


def _best_cvss_score(cvss: dict) -> float | None:
    """Trivy reports CVSS per data source (nvd/ghsa/redhat/...); pick one V3 score."""
    for source in ("nvd", "ghsa", "redhat"):
        score = cvss.get(source, {}).get("V3Score")
        if score is not None:
            return float(score)
    return None


def parse_trivy_json(data: dict) -> list[Finding]:
    """Convert a parsed Trivy `fs`/`image` JSON report into a flat list of Findings."""
    findings: list[Finding] = []
    for result in data.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            findings.append(
                Finding(
                    cve_id=vuln["VulnerabilityID"],
                    package=vuln["PkgName"],
                    installed_version=vuln["InstalledVersion"],
                    fixed_version=vuln.get("FixedVersion") or None,
                    cvss_score=_best_cvss_score(vuln.get("CVSS", {})),
                    description=vuln.get("Description", ""),
                )
            )
    return findings


def run_scan(target_path: str) -> list[Finding]:
    """Run `trivy fs <target_path>` and return the parsed Findings.

    Raises TrivyNotFoundError if the CLI isn't installed, TrivyScanError if the
    scan itself fails.
    """
    if shutil.which(TRIVY_BINARY) is None:
        raise TrivyNotFoundError(
            "trivy CLI not found on PATH. Install it from "
            "https://github.com/aquasecurity/trivy and retry."
        )

    result = subprocess.run(
        [TRIVY_BINARY, "fs", "--scanners", "vuln", "--format", "json", target_path],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise TrivyScanError(f"trivy exited with {result.returncode}: {result.stderr}")

    return parse_trivy_json(json.loads(result.stdout))
