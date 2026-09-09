from typing import List

from proof.models import Finding


def compute_confidence(findings: List[Finding], ai_findings: List[Finding]) -> float:
    if not findings:
        return 1.0

    base = 1.0
    for finding in findings:
        if finding.severity == "critical":
            base -= 0.4
        elif finding.severity == "high":
            base -= 0.3
        elif finding.severity == "medium":
            base -= 0.2
        elif finding.severity == "low":
            base -= 0.1

    return max(0.0, base)
