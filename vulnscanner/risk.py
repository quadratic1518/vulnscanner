"""
Risk scoring: converts CVSS numeric scores into the risk bands used
throughout the tool (matches the infographic: Critical / High / Medium /
Low / Info), plus helpers for sorting and aggregate risk summaries.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


# Ordering used for sorting findings, worst first.
_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

# Display colors (hex) so the GUI/report can stay visually consistent
# with the infographic's palette.
SEVERITY_COLORS = {
    Severity.CRITICAL: "#E53935",
    Severity.HIGH: "#FB8C00",
    Severity.MEDIUM: "#F4B400",
    Severity.LOW: "#43A047",
    Severity.INFO: "#1E88E5",
}


def score_to_severity(cvss_score: float | None) -> Severity:
    """Map a CVSS v3.x base score (0.0-10.0) to a Severity band.

    None / unknown scores are treated as INFO rather than dropped, so
    findings without a matched CVE still surface in the report.
    """
    if cvss_score is None:
        return Severity.INFO
    if cvss_score >= 9.0:
        return Severity.CRITICAL
    if cvss_score >= 7.0:
        return Severity.HIGH
    if cvss_score >= 4.0:
        return Severity.MEDIUM
    if cvss_score > 0.0:
        return Severity.LOW
    return Severity.INFO


def sort_key(severity: Severity) -> int:
    return _SEVERITY_ORDER[severity]


@dataclass
class RiskSummary:
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0

    def as_dict(self) -> dict:
        return {
            "total": self.total,
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
            "info": self.info,
        }


def summarize(severities: Iterable[Severity]) -> RiskSummary:
    summary = RiskSummary()
    for sev in severities:
        summary.total += 1
        if sev == Severity.CRITICAL:
            summary.critical += 1
        elif sev == Severity.HIGH:
            summary.high += 1
        elif sev == Severity.MEDIUM:
            summary.medium += 1
        elif sev == Severity.LOW:
            summary.low += 1
        else:
            summary.info += 1
    return summary
