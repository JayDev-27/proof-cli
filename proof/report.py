"""Terminal rendering for scan results."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .models import Finding, ScanResult, Severity

console = Console()

SEVERITY_COLOR = {
    Severity.CRITICAL: "red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "white",
}

VERDICT_STYLE = {
    "SAFE": ("bold white on green", "SAFE"),
    "WARNING": ("bold black on yellow", "WARNING"),
    "BLOCK": ("bold white on red", "BLOCK"),
}


def print_banner() -> None:
    console.rule("[bold cyan]PROOF[/bold cyan] -- AI Software Verification Layer")


def print_step(label: str) -> None:
    console.print(f"  [green]\u2713[/green] {label}")


def print_summary(result: ScanResult) -> None:
    counts = result.counts_by_severity()
    table = Table(show_header=True, header_style="bold")
    table.add_column("Severity")
    table.add_column("Count", justify="right")
    for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        table.add_row(severity.value, str(counts[severity.value]))
    console.print(table)

    style, label = VERDICT_STYLE.get(result.verdict, ("white", result.verdict))
    console.print()
    console.print(f"SHIP CONFIDENCE: [bold]{result.ship_confidence}%[/bold]")
    console.print(Panel(Text(f" {label} ", justify="center"), style=style))


def print_finding(finding: Finding, index: int, total: int) -> None:
    color = SEVERITY_COLOR.get(finding.severity, "white")
    header = f"[{color}]{finding.severity.value}[/{color}] {finding.title}  ({index}/{total})"

    body = Text()
    body.append("File: ", style="dim")
    body.append(f"{finding.file}", style="bold")
    if finding.line:
        body.append(f":{finding.line}")
    body.append("\n\n")
    body.append("CLAIM\n", style="bold")
    body.append(f"{finding.claim}\n\n")
    body.append("EVIDENCE\n", style="bold")
    for item in finding.evidence:
        body.append(f"  \u2022 {item}\n")
    if finding.suggested_test:
        body.append("\nSUGGESTED REPRODUCTION TEST\n", style="bold")
        body.append(f"{finding.suggested_test}\n")
    if finding.test_result:
        result_style = {"FAILED": "bold red", "PASSED": "bold green"}.get(finding.test_result, "yellow")
        body.append("\nREPRODUCTION RESULT: ", style="bold")
        body.append(f"{finding.test_result}\n", style=result_style)
    if finding.remediation:
        body.append("\nREMEDIATION\n", style="bold")
        body.append(f"{finding.remediation}\n")
    body.append(f"\nConfidence: {finding.confidence}%   ", style="dim")
    body.append(f"Source: {finding.source}   ", style="dim")
    if finding.cwe:
        body.append(f"{finding.cwe}", style="dim")

    console.print(Panel(body, title=header, border_style=color))


def print_claim_verdict(result: ScanResult) -> None:
    if result.claim is None:
        return
    verdict = "SUPPORTED" if result.claim_verified else "NOT SUPPORTED"
    style = "bold white on green" if result.claim_verified else "bold white on red"
    console.print(
        Panel(
            f"CLAIM: {result.claim}\n\nVERDICT: [{style}] {verdict} [/{style}]\n\n{result.claim_reasoning or ''}",
            title="AI Claim Verification",
        )
    )


def render(result: ScanResult) -> None:
    print_banner()
    console.print(f"Analyzed {result.files_analyzed} changed file(s).\n")
    for step in result.steps_run:
        print_step(step)
    console.print()

    print_claim_verdict(result)

    if not result.findings:
        console.print(Panel("[bold green]No findings. This change looks clean.[/bold green]"))
    else:
        sorted_findings = sorted(result.findings, key=lambda f: -f.severity.rank)
        for i, finding in enumerate(sorted_findings, start=1):
            print_finding(finding, i, len(sorted_findings))

    console.print()
    print_summary(result)
