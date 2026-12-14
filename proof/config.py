"""Repository policy can restrict, but never opt into, network access."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import click
import yaml

from .scorer import SEVERITY_THRESHOLD_RANK


@dataclass
class ProofConfig:
    ai_enabled: bool
    model: str
    dependency_scan_enabled: bool
    fail_on: str
    api_key: Optional[str]


def load_config(path: str = ".proof.yml") -> ProofConfig:
    p = Path(path)
    try:
        if p.is_symlink():
            raise ValueError
        data = yaml.safe_load(p.read_text(encoding="utf8")) if p.exists() else {}
        if data is None:
            data = {}
        if not isinstance(data, dict) or data.keys() - {"ai", "dependency_scan", "fail_on", "ignore_paths"}:
            raise ValueError
        if "ignore_paths" in data:
            click.echo("Warning: ignore_paths is unsupported. All changed paths are scanned.", err=True)
        ai = data.get("ai", {})
        deps = data.get("dependency_scan", {})
        for section in (ai, deps):
            if not isinstance(section, dict) or not isinstance(section.get("enabled", True), bool):
                raise ValueError
        if ai.keys() - {"enabled", "model"} or deps.keys() - {"enabled"}:
            raise ValueError
        model = os.getenv("PROOF_MODEL") or ai.get("model", "claude-sonnet-4-6")
        threshold = data.get("fail_on", "critical")
        if not isinstance(model, str) or not model.strip() or threshold not in SEVERITY_THRESHOLD_RANK:
            raise ValueError
    except (OSError, ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise click.UsageError("Invalid .proof.yml. Check configuration against the README.") from exc
    return ProofConfig(
        ai.get("enabled", True), model, deps.get("enabled", True), threshold, os.getenv("ANTHROPIC_API_KEY")
    )
