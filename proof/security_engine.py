import re
from typing import List, Tuple

from proof.models import Finding


PATTERNS = [
    ("SQL Injection", re.compile(r"(?i)execute\(.*\+.*%s"), "critical"),
    ("Command Injection", re.compile(r"subprocess\.(call|run|Popen)\(.*\+"), "critical"),
    ("XSS", re.compile(r"innerHTML\s*=\s*.*\+"), "high"),
    ("Insecure Deserialization", re.compile(r"pickle\.loads?\("), "high"),
    ("Disabled TLS", re.compile(r"verify\s*=\s*False"), "high"),
]


def scan_diff(files: List[Tuple[str, str]]) -> List[Finding]:
    findings = []
    for filepath, patch in files:
        for line in patch.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                for name, pattern, severity in PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                category="pattern",
                                title=name,
                                file=filepath,
                                line=line,
                                severity=severity,
                                confidence=0.9,
                                evidence=f"Pattern matched: {pattern.pattern}",
                            )
                        )
    return findings
