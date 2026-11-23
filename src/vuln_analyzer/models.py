"""Shared data models passed between pipeline stages."""

from dataclasses import dataclass, field


@dataclass
class Finding:
    """A single known vulnerability reported by the scanner (deterministic)."""

    cve_id: str
    package: str
    installed_version: str
    fixed_version: str | None
    cvss_score: float | None
    description: str


@dataclass
class ContextInfo:
    """Where (if anywhere) the vulnerable package is actually used in the target repo."""

    is_imported: bool
    is_called: bool
    snippets: list[str] = field(default_factory=list)


@dataclass
class Verdict:
    """The LLM's contextual judgement for one finding. Never decides whether the CVE exists."""

    is_reachable: bool
    confidence: str
    rationale: str
    suggested_action: str


@dataclass
class RankedFinding:
    """A finding plus its context and verdict, after risk scoring."""

    finding: Finding
    context: ContextInfo
    verdict: Verdict
    priority_score: float
