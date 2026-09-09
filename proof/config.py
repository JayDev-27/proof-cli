"""Configuration loading for Proof (.proof.yml + environment variables)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

import yaml
from dotenv import load_dotenv

load_dotenv()

DEFAULT_CONFIG = {
    "ai": {"enabled": True, "model": os.environ.get("PROOF_MODEL", "claude-sonnet-5")},
    "dependency_scan": {"enabled": True},
    "fail_on": "critical",
    "ignore_paths": ["tests/", "*.md", "*.lock"],
}


@dataclass
class ProofConfig:
    ai_enabled: bool
    model: str
    dependency_scan_enabled: bool
    fail_on: str
    ignore_paths: List[str]
    api_key: Optional[str]

    @property
    def has_api_key(self) -> bool:
        return bool(self.api_key)


def load_config(path: str = ".proof.yml") -> ProofConfig:
    data = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_CONFIG.items()}
    p = Path(path)
    if p.exists():
        try:
            user_cfg = yaml.safe_load(p.read_text()) or {}
        except yaml.YAMLError:
            user_cfg = {}
        for key, value in user_cfg.items():
            if isinstance(value, dict) and isinstance(data.get(key), dict):
                data[key].update(value)
            else:
                data[key] = value

    return ProofConfig(
        ai_enabled=bool(data.get("ai", {}).get("enabled", True)),
        model=data.get("ai", {}).get("model", "claude-sonnet-5"),
        dependency_scan_enabled=bool(data.get("dependency_scan", {}).get("enabled", True)),
        fail_on=str(data.get("fail_on", "critical")).lower(),
        ignore_paths=list(data.get("ignore_paths", [])),
        api_key=os.environ.get("ANTHROPIC_API_KEY"),
    )
