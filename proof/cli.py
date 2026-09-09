"""Proof CLI -- proves AI-generated code is safe before it ships."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click

from . import __version__
from .ai_engine import verify_with_ai
from .config import load_config
from .dependency_engine import scan_dependencies
from .git_engine import GitError, get_diff, is_git_repo, parse_unified_diff
from .models import ScanResult
from .report import console, render
from .scorer import compute_ship_confidence, overall_verdict, should_fail_ci
from .secrets_engine import scan_secrets
from .security_engine import scan_security


@click.group()
@click.version_option(__version__, prog_name="proof")
def main() -> None:
    """Proof: AI writes the code. Proof proves it's safe, correct, and production-ready."""


@main.command()
def init() -> None:
    """Set up Proof in the current repository."""
    if not is_git_repo():
        console.print("[red]This directory is not a git repository. Run 'git init' first.[/red]")
        sys.exit(1)

    config_path = Path(".proof.yml")
    if config_path.exists():
        console.print("[yellow].proof.yml already exists -- leaving it as is.[/yellow]")
    else:
        config_path.write_text(
            "ai:\n"
            "  enabled: true\n"
            "  model: claude-sonnet-5\n"
            "dependency_scan:\n"
            "  enabled: true\n"
            "fail_on: critical\n"
            "ignore_paths:\n"
            "  - tests/\n"
            '  - "*.md"\n'
        )
        console.print("[green]Created .proof.yml[/green]")

    env_path = Path(".env")
    if not env_path.exists():
        env_path.write_text("ANTHROPIC_API_KEY=\n")
        console.print("[green]Created .env -- add your Anthropic API key to enable AI verification.[/green]")
    else:
        console.print("[yellow].env already exists -- leaving it as is.[/yellow]")

    console.print("\nNext step: [bold]proof scan[/bold]")


def _run_pipeline(
    mode: str, use_ai: bool, use_deps: bool, claim: Optional[str] = None, base_ref: Optional[str] = None
) -> ScanResult:
    config = load_config()

    try:
        diff_text = get_diff(mode, base_ref=base_ref)
    except GitError as exc:
        console.print(f"[red]Git error: {exc}[/red]")
        sys.exit(1)

    parsed = parse_unified_diff(diff_text)
    steps = ["Understanding change"]

    findings = []
    findings += scan_secrets(parsed)
    findings += scan_security(parsed)
    steps.append("Security & secrets analysis")

    if use_deps and config.dependency_scan_enabled:
        findings += scan_dependencies(".")
        steps.append("Dependency analysis (OSV.dev)")

    claim_verified = None
    claim_reasoning = None
    if use_ai and config.ai_enabled:
        if not config.has_api_key:
            console.print("[yellow]AI verification skipped: set ANTHROPIC_API_KEY to enable it.[/yellow]")
        else:
            try:
                ai_findings, claim_verified, claim_reasoning = verify_with_ai(
                    diff_text, claim=claim, model=config.model, api_key=config.api_key
                )
                findings += ai_findings
                steps.append("AI claim & correctness verification")
            except RuntimeError as exc:
                console.print(f"[yellow]AI verification skipped: {exc}[/yellow]")

    score = compute_ship_confidence(findings)
    verdict = overall_verdict(score, findings)

    return ScanResult(
        files_analyzed=len(parsed),
        findings=findings,
        ship_confidence=score,
        verdict=verdict,
        steps_run=steps,
        claim=claim,
        claim_verified=claim_verified,
        claim_reasoning=claim_reasoning,
    )


@main.command()
@click.option(
    "--mode",
    type=click.Choice(["working", "staged", "all", "branch"]),
    default="working",
    help="Which changes to analyze. Use 'branch' in CI to diff against a base branch.",
)
@click.option("--base", "base_ref", default="origin/main", help="Base ref to diff against when --mode=branch.")
@click.option("--ai/--no-ai", default=True, help="Enable AI-based correctness/claim verification.")
@click.option("--deps/--no-deps", default=True, help="Enable dependency vulnerability scanning.")
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low", "none"]),
    default=None,
    help="Exit non-zero if a finding at/above this severity exists (for CI).",
)
@click.option("--json", "json_out", type=click.Path(), default=None, help="Write results as JSON to this path.")
def scan(
    mode: str, base_ref: str, ai: bool, deps: bool, fail_on: Optional[str], json_out: Optional[str]
) -> None:
    """Scan the current diff for security, dependency, and correctness issues."""
    if not is_git_repo():
        console.print("[red]Not a git repository.[/red]")
        sys.exit(1)

    result = _run_pipeline(mode=mode, use_ai=ai, use_deps=deps, base_ref=base_ref if mode == "branch" else None)
    render(result)

    if json_out:
        Path(json_out).write_text(result.to_json())
        console.print(f"\n[dim]Wrote JSON report to {json_out}[/dim]")

    config = load_config()
    threshold = fail_on or config.fail_on
    if should_fail_ci(result.findings, threshold):
        sys.exit(1)


@main.command()
@click.option("--claim", required=True, help='The claim to verify, e.g. "Fixed the SQL injection in search".')
@click.option("--mode", type=click.Choice(["working", "staged", "all"]), default="working")
def verify(claim: str, mode: str) -> None:
    """Ask Proof to independently verify a claim about your change (e.g. an AI agent's summary)."""
    if not is_git_repo():
        console.print("[red]Not a git repository.[/red]")
        sys.exit(1)

    config = load_config()
    if not config.has_api_key:
        console.print("[red]ANTHROPIC_API_KEY is required for 'proof verify'. Set it in your .env.[/red]")
        sys.exit(1)

    result = _run_pipeline(mode=mode, use_ai=True, use_deps=False, claim=claim)
    render(result)

    if result.claim_verified is False:
        sys.exit(1)


if __name__ == "__main__":
    main()
