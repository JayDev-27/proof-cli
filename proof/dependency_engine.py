import requests
from typing import List

from proof.models import Finding


def scan_dependencies(config) -> List[Finding]:
    findings = []
    try:
        resp = requests.get("https://osv.dev/api/v1/query", timeout=10)
        if resp.status_code != 200:
            return findings
    except Exception:
        return findings

    return findings
