"""Dependency vulnerability scanning via the OSV.dev API.

OSV.dev (https://osv.dev) is a free, open vulnerability database maintained
by Google and the open source security community. No API key is required.
All network calls fail gracefully if OSV is unreachable — a dependency
scan should never be the reason a whole `proof scan` run crashes.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List, Optional, Tuple

import requests

from .models import Category, Finding, Severity

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
TIMEOUT_SECONDS = 8


def _parse_requirements_txt(path: Path) -> List[Tuple[str, str]]:
    packages = []
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        match = re.match(r"^([A-Za-z0-9_.\-]+)\s*==\s*([A-Za-z0-9_.\-]+)", line)
        if match:
            packages.append((match.group(1), match.group(2)))
    return packages


def _parse_package_json(path: Path) -> List[Tuple[str, str]]:
    packages = []
    try:
        data = json.loads(path.read_text(errors="ignore"))
    except json.JSONDecodeError:
        return packages
    for section in ("dependencies", "devDependencies"):
        for name, version in (data.get(section) or {}).items():
            clean_version = re.sub(r"^[^\d]*", "", version)
            if clean_version:
                packages.append((name, clean_version))
    return packages


def discover_dependencies(root: str = ".") -> List[Tuple[str, str, str]]:
    """Returns (ecosystem, name, version) tuples for manifests found at repo root."""
    root_path = Path(root)
    deps: List[Tuple[str, str, str]] = []

    req_file = root_path / "requirements.txt"
    if req_file.exists():
        deps += [("PyPI", name, version) for name, version in _parse_requirements_txt(req_file)]

    pkg_file = root_path / "package.json"
    if pkg_file.exists():
        deps += [("npm", name, version) for name, version in _parse_package_json(pkg_file)]

    return deps


def _query_osv(deps: List[Tuple[str, str, str]]) -> dict:
    queries = [
        {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
        for ecosystem, name, version in deps
    ]
    response = requests.post(OSV_BATCH_URL, json={"queries": queries}, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    return response.json()


def _fetch_vuln_summary(vuln_id: str) -> Optional[dict]:
    try:
        response = requests.get(OSV_VULN_URL.format(id=vuln_id), timeout=TIMEOUT_SECONDS)
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        return None


def _severity_from_osv(vuln: dict) -> Severity:
    for sev in vuln.get("severity", []):
        score = sev.get("score", "")
        if score.startswith("CVSS"):
            numbers = re.findall(r"\d+\.\d+", score)
            if not numbers:
                continue
            numeric = float(numbers[0])
            if numeric >= 9.0:
                return Severity.CRITICAL
            if numeric >= 7.0:
                return Severity.HIGH
            if numeric >= 4.0:
                return Severity.MEDIUM
            return Severity.LOW
    return Severity.MEDIUM


def scan_dependencies(root: str = ".", max_lookups: int = 15) -> List[Finding]:
    findings: List[Finding] = []
    deps = discover_dependencies(root)
    if not deps:
        return findings

    try:
        results = _query_osv(deps)
    except requests.RequestException:
        # Offline, DNS-blocked, or OSV unreachable -- skip silently rather
        # than failing the whole scan.
        return findings

    counter = 0
    lookups = 0
    for (ecosystem, name, version), result in zip(deps, results.get("results", [])):
        vuln_ids = [v["id"] for v in result.get("vulns", [])]
        for vuln_id in vuln_ids:
            if lookups >= max_lookups:
                break
            lookups += 1
            detail = _fetch_vuln_summary(vuln_id) or {"id": vuln_id, "summary": "", "severity": []}
            counter += 1
            severity = _severity_from_osv(detail)
            summary = detail.get("summary") or "See advisory for details."
            findings.append(
                Finding(
                    id=f"dep-{counter}",
                    title=f"Known vulnerability in {name}@{version} ({vuln_id})",
                    category=Category.DEPENDENCY,
                    severity=severity,
                    confidence=95,
                    file="requirements.txt" if ecosystem == "PyPI" else "package.json",
                    line=None,
                    claim=f"{name}@{version} has a publicly disclosed vulnerability: {vuln_id}.",
                    evidence=[summary[:300], f"Source: https://osv.dev/vulnerability/{vuln_id}"],
                    source="osv",
                    remediation=f"Upgrade {name} to a patched version referenced in the {vuln_id} advisory.",
                )
            )
    return findings
