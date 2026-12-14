"""Core data models for Proof findings and scan results."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


class Category(str, Enum):
    SECURITY = "security"
    SECRET = "secret"
    DEPENDENCY = "dependency"
    CORRECTNESS = "correctness"
    AI_CLAIM = "ai-claim"


@dataclass
class Finding:
    id: str
    title: str
    category: Category
    severity: Severity
    confidence: int  # 0-100, this is a model/heuristic estimate, not a guarantee
    file: str
    line: Optional[int]
    claim: str
    evidence: List[str]
    source: str  # "pattern" | "secret" | "osv" | "ai"
    remediation: Optional[str] = None
    cwe: Optional[str] = None
    suggested_test: Optional[str] = None
    snippet: Optional[str] = None
    patch: Optional[str] = None  # unified diff proposed by `proof fix`
    test_result: Optional[str] = None  # "PASSED" | "FAILED" | "ERROR" | "TIMEOUT" | None
    test_output: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanResult:
    files_analyzed: int
    findings: List[Finding] = field(default_factory=list)
    ship_confidence: int = 100
    verdict: str = "NO MATCHES"
    steps_run: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    claim: Optional[str] = None
    claim_verified: Optional[bool] = None
    claim_reasoning: Optional[str] = None

    def counts_by_severity(self) -> dict:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def to_json(self) -> str:
        return json.dumps(
            {
                "files_analyzed": self.files_analyzed,
                "steps_run": self.steps_run,
                "errors": self.errors,
                "ship_confidence": self.ship_confidence,
                "verdict": self.verdict,
                "claim": self.claim,
                "claim_verified": self.claim_verified,
                "claim_reasoning": self.claim_reasoning,
                "findings": [f.to_dict() for f in self.findings],
            },
            indent=2,
        )
