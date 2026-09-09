import json
from typing import List, Optional

from rich.console import Console
from rich.table import Table

from proof.models import Finding


console = Console()


def render_report(findings: List[Finding], confidence: float, json_path: Optional[str] = None):
    if json_path:
        payload = {
            "confidence": confidence,
            "findings": [finding.to_dict() for finding in findings],
        }
        with open(json_path, "w") as f:
            json.dump(payload, f, indent=2)
        return

    table = Table(title=f"Proof Scan — confidence: {confidence:.2f}")
    table.add_column("Category", style="cyan")
    table.add_column("Title", style="magenta")
    table.add_column("Severity", style="red")
    table.add_column("Confidence", style="green")
    table.add_column("Evidence")

    for finding in findings:
        table.add_row(
            finding.category,
            finding.title,
            finding.severity,
            f"{finding.confidence:.2f}",
            finding.evidence,
        )

    console.print(table)
