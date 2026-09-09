from dataclasses import dataclass, asdict


@dataclass
class Finding:
    category: str
    title: str
    file: str
    line: str
    severity: str
    confidence: float
    evidence: str

    def to_dict(self):
        return asdict(self)
