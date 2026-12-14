"""Computes an aggregate ship-confidence score and verdict from findings."""

from __future__ import annotations

from typing import List

from .models import Finding, Severity

PENALTY = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 18,
    Severity.MEDIUM: 7,
    Severity.LOW: 2,
    Severity.INFO: 0,
}


def compute_ship_confidence(findings: List[Finding]) -> int:
    score = 100
    for finding in findings:
        score -= PENALTY[finding.severity]
    return max(0, min(100, score))


def overall_verdict(score: int, findings: List[Finding]) -> str:
    has_critical = any(f.severity == Severity.CRITICAL for f in findings)
    has_high = any(f.severity == Severity.HIGH for f in findings)

    if has_critical or score < 40:
        return "BLOCK"
    if has_high or score < 75:
        return "WARNING"
    return "REVIEW" if findings else "NO MATCHES"


SEVERITY_THRESHOLD_RANK = {
    "critical": Severity.CRITICAL.rank,
    "high": Severity.HIGH.rank,
    "medium": Severity.MEDIUM.rank,
    "low": Severity.LOW.rank,
    "none": 99,
}


def should_fail_ci(findings: List[Finding], fail_on: str) -> bool:
    threshold = SEVERITY_THRESHOLD_RANK.get(fail_on.lower(), Severity.CRITICAL.rank)
    return any(f.severity.rank >= threshold for f in findings)
