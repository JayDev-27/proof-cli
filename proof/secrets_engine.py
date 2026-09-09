import re
from typing import List, Tuple

from proof.models import Finding


SECRET_PATTERNS = [
    (re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*=\s*[\"'][^\"']+"), "Hardcoded credential"),
]


def scan_secrets(files: List[Tuple[str, str]]) -> List[Finding]:
    findings = []
    for filepath, patch in files:
        for line in patch.splitlines():
            if line.startswith("+") and not line.startswith("+++"):
                for pattern, title in SECRET_PATTERNS:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                category="secret",
                                title=title,
                                file=filepath,
                                line=line,
                                severity="critical",
                                confidence=0.95,
                                evidence=f"Matched secret pattern: {pattern.pattern}",
                            )
                        )
    return findings
