import os
from dataclasses import dataclass

import yaml
from dotenv import load_dotenv


@dataclass
class AIConfig:
    enabled: bool = True
    model: str = "claude-sonnet-5"


@dataclass
class Config:
    ai: AIConfig
    dependency_scan: bool = True
    fail_on: str = "critical"
    ignore_paths: list = None

    def __post_init__(self):
        if self.ignore_paths is None:
            self.ignore_paths = []


def load_config() -> Config:
    load_dotenv()
    path = os.path.join(os.getcwd(), ".proof.yml")
    if not os.path.exists(path):
        return Config(ai=AIConfig())

    with open(path, "r") as f:
        data = yaml.safe_load(f) or {}

    ai_data = data.get("ai", {})
    return Config(
        ai=AIConfig(
            enabled=ai_data.get("enabled", True),
            model=ai_data.get("model", "claude-sonnet-5"),
        ),
        dependency_scan=data.get("dependency_scan", True),
        fail_on=data.get("fail_on", "critical"),
        ignore_paths=data.get("ignore_paths", []),
    )
